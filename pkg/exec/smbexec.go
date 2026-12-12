package exec

import "fmt"

// runSMBExec creates a temporary service whose BinaryPathName IS the command,
// starts it, then deletes the service. No disk artifact beyond the service entry.
// Command output is not captured (service stdout goes nowhere); redirect to a file
// and retrieve via SMB if needed.
func runSMBExec(command string, cfg *ExecConfig) (*ExecResult, error) {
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

	svcName := randName("Svc")
	if cfg.ServiceName != "" {
		svcName = cfg.ServiceName
	}

	// Wrap bare commands so the service binary path is valid
	binPath := wrapCommand(command)
	fmt.Printf("[*] SMBExec: %s -> service %q\n", cfg.Target, svcName)

	svcHandle, err := createSvc(s, scmHandle, svcName, binPath)
	if err != nil {
		return nil, err
	}
	defer closeSvcHandle(s, svcHandle)
	defer deleteSvc(s, svcHandle)

	if err := startSvc(s, svcHandle); err != nil {
		fmt.Printf("[!] StartService: %v (command likely executed)\n", err)
	}

	fmt.Printf("[+] SMBExec complete on %s\n", cfg.Target)
	return &ExecResult{Method: MethodSMBExec, Target: cfg.Target, Command: command}, nil
}

// wrapCommand ensures command is executed as a valid service binary path.
// Services need an executable path; arbitrary commands must go through cmd.exe.
func wrapCommand(cmd string) string {
	// If it already starts with a fully-qualified path or looks like an executable, use it.
	if len(cmd) > 2 && cmd[1] == ':' {
		return cmd
	}
	return `%COMSPEC% /Q /c ` + cmd
}
