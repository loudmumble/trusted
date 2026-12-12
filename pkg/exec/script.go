package exec

import (
	"fmt"
	"math/rand"
	"os"
)

// runPythonScript delivers and executes a Python script on the target.
// The script is uploaded via SMB and executed with python.exe / python3.exe.
// Delivery method defaults to SMBExec-style service execution.
func runPythonScript(command string, cfg *ExecConfig) (*ExecResult, error) {
	return runScriptDelivery("python", command, cfg)
}

// runBATScript delivers and executes a batch file on the target.
func runBATScript(command string, cfg *ExecConfig) (*ExecResult, error) {
	return runScriptDelivery("bat", command, cfg)
}

func runScriptDelivery(kind, command string, cfg *ExecConfig) (*ExecResult, error) {
	var (
		scriptData []byte
		ext        string
		interpreter string
	)

	switch kind {
	case "python":
		ext = ".py"
		interpreter = "python.exe"
	case "bat":
		ext = ".bat"
		interpreter = ""
	default:
		return nil, fmt.Errorf("unknown script kind: %s", kind)
	}

	// Prefer explicit script data/file over inline command
	if len(cfg.ScriptData) > 0 {
		scriptData = cfg.ScriptData
	} else if cfg.ScriptFile != "" {
		var err error
		scriptData, err = os.ReadFile(cfg.ScriptFile)
		if err != nil {
			return nil, fmt.Errorf("read script file: %w", err)
		}
	} else if command != "" {
		// Treat command as the script body
		scriptData = []byte(command)
	} else {
		return nil, fmt.Errorf("no script content (--script-file or --script-data required)")
	}

	remoteName := fmt.Sprintf("sc_%04d%s", rand.Intn(9999), ext)
	remotePath := cfg.RemoteTemp + `\` + remoteName

	// Step 1: Upload script via SMB to ADMIN$/Windows/Temp or C$/Windows/Temp
	s, err := dialSMB(cfg)
	if err != nil {
		return nil, err
	}
	defer s.close()

	s.negotiate()
	s.sessionSetup()

	// Try ADMIN$ first; fall back to C$
	share := "ADMIN$"
	relName := `Temp\` + remoteName
	if err := s.treeConnect(share); err != nil {
		share = "C$"
		relName = `Windows\Temp\` + remoteName
		if err := s.treeConnect(share); err != nil {
			return nil, fmt.Errorf("tree connect %s: %w", share, err)
		}
	}

	fmt.Printf("[*] Script: uploading %s to \\\\%s\\%s\\%s (%d bytes)\n",
		kind, cfg.Target, share, relName, len(scriptData))

	if err := s.createFile(relName); err != nil {
		return nil, fmt.Errorf("create remote script: %w", err)
	}
	if err := s.writeFile(scriptData); err != nil {
		s.closeHandle()
		return nil, fmt.Errorf("write remote script: %w", err)
	}
	s.closeHandle()

	// Step 2: Execute via SMBExec-style service
	var execCmd string
	if interpreter != "" {
		// Try common Python locations
		execCmd = fmt.Sprintf(`%s %s`, interpreter, remotePath)
	} else {
		// BAT file: run directly via cmd.exe
		execCmd = remotePath
	}

	// If output collection requested, redirect to a file
	outFile := cfg.OutputFile
	if cfg.ReadOutput && outFile == "" {
		outFile = cfg.RemoteTemp + `\out_` + fmt.Sprintf("%04d", rand.Intn(9999)) + `.tmp`
	}
	if outFile != "" {
		execCmd = fmt.Sprintf(`cmd.exe /Q /c "%s" > "%s" 2>&1`, execCmd, outFile)
	}

	// Use SMBExec to trigger execution
	execCfg := *cfg
	execCfg.OutputFile = outFile
	result, err := runSMBExec(execCmd, &execCfg)
	if err != nil {
		return nil, err
	}

	// Cleanup: delete uploaded script
	if cfg.DeleteAfter {
		s2, err2 := dialSMB(cfg)
		if err2 == nil {
			s2.negotiate()
			s2.sessionSetup()
			s2.treeConnect(share)
			s2.deleteRemoteFile(relName)
			s2.close()
		}
	}

	result.Method = MethodPython
	if kind == "bat" {
		result.Method = MethodBAT
	}
	return result, nil
}
