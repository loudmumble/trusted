package exec

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// runPSExec uploads a binary to \\target\ADMIN$ (or cfg.ShareName), creates a
// service pointing to it, executes it, then cleans up.
func runPSExec(command string, cfg *ExecConfig) (*ExecResult, error) {
	if cfg.LocalFile == "" {
		return nil, fmt.Errorf("PSExec requires --local-file: path to binary to upload")
	}

	payload, err := os.ReadFile(cfg.LocalFile)
	if err != nil {
		return nil, fmt.Errorf("read local file %s: %w", cfg.LocalFile, err)
	}

	share := "ADMIN$"
	if cfg.ShareName != "" {
		share = cfg.ShareName
	}

	remoteName := cfg.RemoteName
	if remoteName == "" {
		remoteName = randName("svc") + ".exe"
	}

	// Step 1: Upload binary via SMB
	s, err := dialSMB(cfg)
	if err != nil {
		return nil, err
	}
	defer s.close()

	if err := s.negotiate(); err != nil {
		return nil, fmt.Errorf("negotiate: %w", err)
	}
	if err := s.sessionSetup(); err != nil {
		return nil, fmt.Errorf("session setup: %w", err)
	}
	if err := s.treeConnect(share); err != nil {
		return nil, fmt.Errorf("tree connect %s: %w", share, err)
	}

	fmt.Printf("[*] PSExec: uploading %s to \\\\%s\\%s\\%s (%d bytes)\n",
		filepath.Base(cfg.LocalFile), cfg.Target, share, remoteName, len(payload))

	if err := s.createFile(remoteName); err != nil {
		return nil, fmt.Errorf("create remote file: %w", err)
	}
	if err := s.writeFile(payload); err != nil {
		s.closeHandle()
		return nil, fmt.Errorf("write remote file: %w", err)
	}
	s.closeHandle()

	// Step 2: Create and start service via IPC$
	if err := s.treeConnect("IPC$"); err != nil {
		return nil, fmt.Errorf("tree connect IPC$: %w", err)
	}
	if err := s.createPipe("svcctl"); err != nil {
		return nil, fmt.Errorf("open svcctl pipe: %w", err)
	}
	if err := rpcBind(s, scmUUID); err != nil {
		return nil, fmt.Errorf("RPC bind SCM: %w", err)
	}

	scmHandle, err := openSCM(s)
	if err != nil {
		return nil, err
	}
	defer closeSvcHandle(s, scmHandle)

	// Compute remote path based on share:
	// ADMIN$ maps to %SystemRoot% (usually C:\Windows)
	// C$ maps to C:\
	remotePath := shareToPath(share) + `\` + remoteName

	svcName := randName("PSE")
	svcHandle, err := createSvc(s, scmHandle, svcName, remotePath)
	if err != nil {
		return nil, err
	}

	cleanup := func() {
		closeSvcHandle(s, svcHandle)
		deleteSvc(s, svcHandle)
		// Try to delete the binary from ADMIN$ after a short delay
		if cfg.DeleteAfter {
			time.Sleep(2 * time.Second)
			s2, err2 := dialSMB(cfg)
			if err2 == nil {
				s2.negotiate()
				s2.sessionSetup()
				s2.treeConnect(share)
				s2.deleteRemoteFile(remoteName)
				s2.close()
			}
		}
	}
	defer cleanup()

	fmt.Printf("[*] PSExec: starting service %q -> %s\n", svcName, remotePath)
	if err := startSvc(s, svcHandle); err != nil {
		fmt.Printf("[!] StartService: %v (may have executed)\n", err)
	}

	var output string
	if cfg.ReadOutput && cfg.OutputFile != "" {
		time.Sleep(3 * time.Second)
		output, _ = readOutputFile(cfg, cfg.OutputFile)
	}

	fmt.Printf("[+] PSExec complete on %s\n", cfg.Target)
	return &ExecResult{Method: MethodPSExec, Target: cfg.Target, Command: command, Output: output}, nil
}

func shareToPath(share string) string {
	switch share {
	case "ADMIN$":
		return `%SystemRoot%`
	case "C$":
		return `C:`
	case "D$":
		return `D:`
	default:
		return `C:\Windows\Temp`
	}
}

// readOutputFile connects via SMB and reads a remote file containing command output.
func readOutputFile(cfg *ExecConfig, remotePath string) (string, error) {
	// Convert C:\Windows\Temp\out.txt -> tree="C$", file="Windows\Temp\out.txt"
	share, relPath, err := pathToShareRel(remotePath)
	if err != nil {
		return "", err
	}

	s, err := dialSMB(cfg)
	if err != nil {
		return "", err
	}
	defer s.close()

	s.negotiate()
	s.sessionSetup()
	s.treeConnect(share)
	if err := s.openFileRead(relPath); err != nil {
		return "", err
	}
	defer s.closeHandle()

	data, err := s.readFileAll()
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func pathToShareRel(p string) (share, rel string, err error) {
	if len(p) < 3 || p[1] != ':' {
		return "", "", fmt.Errorf("expected absolute path like C:\\..., got %q", p)
	}
	drive := string([]byte{p[0]}) + "$"
	rel = p[3:] // strip "C:\"
	return drive, rel, nil
}
