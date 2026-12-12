package exec

import (
	"fmt"
	"time"
)

// Method identifies the remote execution technique.
type Method string

const (
	MethodSMBExec    Method = "smbexec"
	MethodPSExec     Method = "psexec"
	MethodSCShell    Method = "scshell"
	MethodWMIExec    Method = "wmiexec"
	MethodDCOMExec   Method = "dcomexec"
	MethodWinRS      Method = "winrs"
	MethodPowerShell Method = "powershell"
	MethodPython     Method = "python"
	MethodBAT        Method = "bat"
)

// DCOMVariant selects the DCOM interface used by DCOMExec.
type DCOMVariant string

const (
	DCOMVariantMMC20        DCOMVariant = "mmc20"        // MMC20.Application – Document.ActiveView.ExecuteShellCommand
	DCOMVariantShellWindows DCOMVariant = "shellwindows" // ShellWindows – ShellExecute on IShellFolderViewDual2
	DCOMVariantShellBrowser DCOMVariant = "shellbrowser" // ShellBrowserWindow – same interface via root folder
)

// ExecConfig holds target and credential information for remote execution.
type ExecConfig struct {
	Target   string // hostname or IP of the target
	Domain   string
	Username string
	Password string
	Hash     string // hex NT hash for pass-the-hash (no colon prefix)
	Kerberos bool
	CCache   string
	Keytab   string
	Timeout  time.Duration

	// PSExec options
	ShareName  string // share to upload payload to (default: ADMIN$)
	LocalFile  string // path to local binary to upload (required for PSExec)
	RemoteName string // filename on remote host (auto-generated if empty)

	// SCShell options
	ServiceName string // existing service to hijack (required for SCShell)

	// WinRM/PowerShell options
	WinRMPort int  // WinRS/PowerShell port (default: 5985)
	HTTPS     bool // use HTTPS (port 5986 if WinRMPort not set)

	// Script delivery options
	ScriptFile string // local script file (Python/BAT); mutually exclusive with ScriptContent
	ScriptData []byte // inline script content (Python/BAT)
	RemoteTemp string // remote temp directory (default: C:\Windows\Temp)
	DeleteAfter bool  // delete uploaded script/binary after execution

	// DCOMExec variant
	DCOMVariant DCOMVariant // which DCOM interface (default: mmc20)

	// WMIExec output collection
	OutputFile string // remote file to write command stdout to (default: auto in %TEMP%)
	ReadOutput bool   // retrieve output via SMB after execution (default: true)

	// Stealth
	ServiceRandName bool // randomise service name (SMBExec, PSExec)
}

// ExecResult contains the output from remote execution.
type ExecResult struct {
	Method   Method
	Target   string
	Command  string
	Output   string
	ExitCode int
}

// Execute runs the given command on the target using the specified method.
func Execute(method Method, command string, cfg *ExecConfig) (*ExecResult, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.RemoteTemp == "" {
		cfg.RemoteTemp = `C:\Windows\Temp`
	}
	if cfg.DCOMVariant == "" {
		cfg.DCOMVariant = DCOMVariantMMC20
	}
	switch method {
	case MethodSMBExec:
		return runSMBExec(command, cfg)
	case MethodPSExec:
		return runPSExec(command, cfg)
	case MethodSCShell:
		return runSCShell(command, cfg)
	case MethodWMIExec:
		return runWMIExec(command, cfg)
	case MethodDCOMExec:
		return runDCOMExec(command, cfg)
	case MethodWinRS:
		return runWinRS(command, cfg)
	case MethodPowerShell:
		return runPowerShell(command, cfg)
	case MethodPython:
		return runPythonScript(command, cfg)
	case MethodBAT:
		return runBATScript(command, cfg)
	default:
		return nil, fmt.Errorf("unknown execution method: %s", method)
	}
}

// ParseMethod converts a string to a Method, returning an error for unknown values.
func ParseMethod(s string) (Method, error) {
	m := Method(s)
	switch m {
	case MethodSMBExec, MethodPSExec, MethodSCShell, MethodWMIExec, MethodDCOMExec,
		MethodWinRS, MethodPowerShell, MethodPython, MethodBAT:
		return m, nil
	}
	return "", fmt.Errorf("unknown method %q; valid: smbexec psexec scshell wmiexec dcomexec winrs powershell python bat", s)
}
