package exec

import (
	"encoding/binary"
	"fmt"
)

// Service Control Manager RPC operations over the \pipe\svcctl named pipe.
// These are shared by SMBExec, PSExec, and SCShell.

func openSCM(s *smbSession) (handle []byte, err error) {
	var stub []byte
	targetU := utf16LE(`\\` + s.cfg.Target)
	chars := uint32(len(targetU)/2 + 1)
	stub = le32(stub, 0x00020000) // Pointer referent
	stub = le32(stub, chars)
	stub = le32(stub, 0)
	stub = le32(stub, chars)
	stub = append(stub, targetU...)
	stub = append(stub, 0, 0) // null terminator
	for len(stub)%4 != 0 {
		stub = append(stub, 0)
	}
	stub = le32(stub, 0)          // Database (NULL)
	stub = le32(stub, 0x000F003F) // SC_MANAGER_ALL_ACCESS

	resp, err := callRPC(s, 15, stub) // OpenSCManagerW (opnum 15)
	if err != nil {
		return nil, fmt.Errorf("OpenSCManagerW: %w", err)
	}
	if len(resp) < 44 {
		return nil, fmt.Errorf("OpenSCManagerW response too short")
	}
	retCode := binary.LittleEndian.Uint32(resp[len(resp)-4:])
	if retCode != 0 {
		return nil, fmt.Errorf("OpenSCManagerW error 0x%08X", retCode)
	}
	return resp[len(resp)-24 : len(resp)-4], nil
}

func createSvc(s *smbSession, scmHandle []byte, name, binPath string) (handle []byte, err error) {
	nameU := utf16LE(name)
	nameChars := uint32(len(nameU)/2 + 1)
	pathU := utf16LE(binPath)
	pathChars := uint32(len(pathU)/2 + 1)

	var stub []byte
	stub = append(stub, scmHandle...)
	stub = le32(stub, nameChars)
	stub = le32(stub, 0)
	stub = le32(stub, nameChars)
	stub = append(stub, nameU...)
	stub = append(stub, 0, 0)
	for len(stub)%4 != 0 {
		stub = append(stub, 0)
	}
	stub = le32(stub, 0)          // DisplayName (NULL)
	stub = le32(stub, 0x000F01FF) // SERVICE_ALL_ACCESS
	stub = le32(stub, 0x00000010) // SERVICE_WIN32_OWN_PROCESS
	stub = le32(stub, 0x00000003) // SERVICE_DEMAND_START
	stub = le32(stub, 0x00000000) // SERVICE_ERROR_IGNORE
	// BinaryPathName
	stub = le32(stub, pathChars)
	stub = le32(stub, 0)
	stub = le32(stub, pathChars)
	stub = append(stub, pathU...)
	stub = append(stub, 0, 0)
	for len(stub)%4 != 0 {
		stub = append(stub, 0)
	}
	stub = le32(stub, 0) // LoadOrderGroup
	stub = le32(stub, 0) // TagId
	stub = le32(stub, 0) // Dependencies
	stub = le32(stub, 0) // ServiceStartName
	stub = le32(stub, 0) // Password
	stub = le32(stub, 0) // PasswordSize

	resp, err := callRPC(s, 12, stub) // CreateServiceW (opnum 12)
	if err != nil {
		return nil, fmt.Errorf("CreateServiceW: %w", err)
	}
	if len(resp) < 28 {
		return nil, fmt.Errorf("CreateServiceW response too short")
	}
	retCode := binary.LittleEndian.Uint32(resp[len(resp)-4:])
	if retCode != 0 {
		return nil, fmt.Errorf("CreateServiceW error 0x%08X", retCode)
	}
	return resp[len(resp)-24 : len(resp)-4], nil
}

func openSvc(s *smbSession, scmHandle []byte, name string) (handle []byte, err error) {
	nameU := utf16LE(name)
	nameChars := uint32(len(nameU)/2 + 1)

	var stub []byte
	stub = append(stub, scmHandle...)
	stub = le32(stub, nameChars)
	stub = le32(stub, 0)
	stub = le32(stub, nameChars)
	stub = append(stub, nameU...)
	stub = append(stub, 0, 0)
	for len(stub)%4 != 0 {
		stub = append(stub, 0)
	}
	stub = le32(stub, 0x000F01FF) // SERVICE_ALL_ACCESS

	resp, err := callRPC(s, 16, stub) // OpenServiceW (opnum 16)
	if err != nil {
		return nil, fmt.Errorf("OpenServiceW: %w", err)
	}
	if len(resp) < 28 {
		return nil, fmt.Errorf("OpenServiceW response too short")
	}
	retCode := binary.LittleEndian.Uint32(resp[len(resp)-4:])
	if retCode != 0 {
		return nil, fmt.Errorf("OpenServiceW error 0x%08X", retCode)
	}
	return resp[len(resp)-24 : len(resp)-4], nil
}

func startSvc(s *smbSession, svcHandle []byte) error {
	var stub []byte
	stub = append(stub, svcHandle...)
	stub = le32(stub, 0) // NumArgs
	stub = le32(stub, 0) // Arguments (NULL)

	resp, err := callRPC(s, 19, stub) // StartServiceW (opnum 19)
	if err != nil {
		return fmt.Errorf("StartServiceW: %w", err)
	}
	if len(resp) >= 4 {
		retCode := binary.LittleEndian.Uint32(resp[len(resp)-4:])
		// 0x420 = ERROR_SERVICE_REQUEST_TIMEOUT (normal — command ran and service exited)
		if retCode != 0 && retCode != 0x420 {
			return fmt.Errorf("StartServiceW error 0x%08X", retCode)
		}
	}
	return nil
}

func deleteSvc(s *smbSession, svcHandle []byte) error {
	_, err := callRPC(s, 2, svcHandle) // DeleteService (opnum 2)
	return err
}

func closeSvcHandle(s *smbSession, handle []byte) {
	if len(handle) > 0 {
		callRPC(s, 0, handle) //nolint:errcheck // CloseServiceHandle (opnum 0), best-effort
	}
}

// queryServiceConfig retrieves the binary path of an existing service.
func queryServiceConfig(s *smbSession, svcHandle []byte) (string, error) {
	var stub []byte
	stub = append(stub, svcHandle...)
	stub = le32(stub, 4096) // cbBufSize

	resp, err := callRPC(s, 17, stub) // QueryServiceConfigW (opnum 17)
	if err != nil {
		return "", fmt.Errorf("QueryServiceConfigW: %w", err)
	}
	// The response is a QUERY_SERVICE_CONFIGW structure (NDR-encoded).
	// BinaryPathName is a pointer to a wide string at a known offset.
	// Minimum: handle(20) + serviceType(4) + startType(4) + errorControl(4) + ptr(4)
	// = 36 bytes before the path. With NDR the actual layout varies; we search for
	// the first valid UTF-16LE printable string after the fixed fields.
	if len(resp) < 64 {
		return "", nil
	}
	// Skip RPC response stub header (24 bytes) then look for the BinaryPathName field.
	// NDR QUERY_SERVICE_CONFIGW: dwServiceType(4), dwStartType(4), dwErrorControl(4),
	// then pointer to lpBinaryPathName, ... The string data follows in the NDR stream.
	for i := 24; i < len(resp)-3; i++ {
		// Skip null chars and non-ASCII high bytes; only process ASCII-range UTF-16LE
		// pairs (low byte non-zero, high byte zero) which cover typical Windows paths.
		if resp[i] == 0 || resp[i+1] != 0 {
			continue
		}
		str := decodeUTF16LE(resp[i:])
		if len(str) > 3 && (str[0] == '%' || str[1] == ':' || str[0] == 'C' || str[0] == 'S') {
			return str, nil
		}
	}
	return "", nil
}

func changeServiceConfig(s *smbSession, svcHandle []byte, newBinPath string) error {
	pathU := utf16LE(newBinPath)
	pathChars := uint32(len(pathU)/2 + 1)

	var stub []byte
	stub = append(stub, svcHandle...)
	stub = le32(stub, 0xFFFFFFFF) // dwServiceType: SERVICE_NO_CHANGE
	stub = le32(stub, 0xFFFFFFFF) // dwStartType: SERVICE_NO_CHANGE
	stub = le32(stub, 0xFFFFFFFF) // dwErrorControl: SERVICE_NO_CHANGE
	// BinaryPathName (pointer present)
	stub = le32(stub, 0x00020000) // referent
	stub = le32(stub, pathChars)
	stub = le32(stub, 0)
	stub = le32(stub, pathChars)
	stub = append(stub, pathU...)
	stub = append(stub, 0, 0)
	for len(stub)%4 != 0 {
		stub = append(stub, 0)
	}
	stub = le32(stub, 0) // LoadOrderGroup (NULL)
	stub = le32(stub, 0) // TagId (NULL)
	stub = le32(stub, 0) // Dependencies (NULL)
	stub = le32(stub, 0) // ServiceStartName (NULL)
	stub = le32(stub, 0) // Password (NULL)
	stub = le32(stub, 0) // PasswordSize
	stub = le32(stub, 0) // DisplayName (NULL)

	resp, err := callRPC(s, 11, stub) // ChangeServiceConfigW (opnum 11)
	if err != nil {
		return fmt.Errorf("ChangeServiceConfigW: %w", err)
	}
	if len(resp) >= 4 {
		retCode := binary.LittleEndian.Uint32(resp[len(resp)-4:])
		if retCode != 0 {
			return fmt.Errorf("ChangeServiceConfigW error 0x%08X", retCode)
		}
	}
	return nil
}

func decodeUTF16LE(b []byte) string {
	if len(b) < 2 {
		return ""
	}
	// Find null terminator (two consecutive zero bytes on even boundary)
	end := 0
	for end+1 < len(b) {
		if b[end] == 0 && b[end+1] == 0 {
			break
		}
		end += 2
	}
	runes := make([]rune, end/2)
	for i := range runes {
		runes[i] = rune(binary.LittleEndian.Uint16(b[i*2:]))
	}
	return string(runes)
}
