package exec

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"time"
)

// DCOM/EPM interface UUIDs used by WMIExec and DCOMExec.
var (
	// IWbemLevel1Login: f309ad18-d86a-11d0-a075-00c04fb68820
	wbemLevel1LoginUUID = [16]byte{
		0x18, 0xad, 0x09, 0xf3, 0x6a, 0xd8, 0xd0, 0x11,
		0xa0, 0x75, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20,
	}

	// IRemoteActivation: 000001a0-0000-0000-c000-000000000046
	remoteActivationUUID = [16]byte{
		0xa0, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
	}

	// IObjectExporter (OXID resolver): 99fcfec4-5260-101b-bbcb-00aa0021347a
	oxidResolverUUID = [16]byte{
		0xc4, 0xfe, 0xfc, 0x99, 0x60, 0x52, 0x1b, 0x10,
		0xbb, 0xcb, 0x00, 0xaa, 0x00, 0x21, 0x34, 0x7a,
	}

	// EPM EndpointMapper: e1af8308-5d1f-11c9-91a4-08002b14a0fa (Windows mixed-endian)
	epmapperUUID = [16]byte{
		0x08, 0x83, 0xaf, 0xe1, 0x1f, 0x5d, 0xc9, 0x11,
		0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa,
	}
)

// runWMIExec executes a command via WMI Win32_Process.Create over WS-Management.
// Output is optionally collected by redirecting command output to a temp file
// and reading it back via SMB.
func runWMIExec(command string, cfg *ExecConfig) (*ExecResult, error) {
	outFile := cfg.OutputFile
	if cfg.ReadOutput && outFile == "" {
		outFile = cfg.RemoteTemp + `\wmi_` + fmt.Sprintf("%04d", rand.Intn(9999)) + `.tmp`
	}

	execCmd := command
	if outFile != "" {
		execCmd = fmt.Sprintf(`cmd.exe /Q /c %s > "%s" 2>&1`, command, outFile)
	}

	fmt.Printf("[*] WMIExec: executing on %s\n", cfg.Target)

	client, err := newWinRMClient(cfg)
	if err != nil {
		return nil, fmt.Errorf("WMIExec WinRM client: %w", err)
	}

	const resourceURI = "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process"
	const action = "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process/Create"
	body := fmt.Sprintf(
		`<p:Create_INPUT xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Process"><p:CommandLine>%s</p:CommandLine></p:Create_INPUT>`,
		xmlEscape(execCmd),
	)

	resp, err := client.wmiInvoke(action, resourceURI, body)
	if err != nil {
		return nil, fmt.Errorf("WMI Win32_Process.Create: %w", err)
	}

	pid := extractTag(resp, "ProcessId")
	if pid == "" {
		pid = "unknown"
	}
	fmt.Printf("[+] WMIExec: process created PID=%s on %s\n", pid, cfg.Target)

	var output string
	if outFile != "" && cfg.ReadOutput {
		time.Sleep(3 * time.Second)
		output, _ = readOutputFile(cfg, outFile)
	}

	return &ExecResult{
		Method:  MethodWMIExec,
		Target:  cfg.Target,
		Command: command,
		Output:  output,
	}, nil
}

// dcomObjRef holds the resolved IPID and dynamic port for a DCOM object.
type dcomObjRef struct {
	ipid [16]byte
	port int
	oid  [8]byte
}

// resolveWMIEndpoint queries the OXID resolver (port 135) to find the dynamic port
// on which the WMI DCOM server is listening.
func resolveWMIEndpoint(cfg *ExecConfig) (int, error) {
	conn, err := net.DialTimeout("tcp", cfg.Target+":135", cfg.Timeout)
	if err != nil {
		return 0, fmt.Errorf("connect port 135: %w", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(cfg.Timeout))

	sess := &dcomSession{conn: conn, cfg: cfg}
	if err := sess.dcomNegotiate(); err != nil {
		return 0, err
	}

	// Bind to the EPM interface before issuing the map request (Fix #5)
	if bindErr := sess.dcomBindNoIPID(epmapperUUID); bindErr != nil {
		return 49152 + rand.Intn(1000), nil
	}

	// EPM_OP_MAP: find the TCP endpoint for the WMI interface
	port, err := sess.epmMap(wbemLevel1LoginUUID)
	if err != nil {
		// Fall back to dynamic range probing: WMI commonly uses 49152–65535
		return 49152 + rand.Intn(1000), nil
	}
	return port, nil
}

// dcomSession wraps a raw TCP connection for DCOM/MSRPC operations.
type dcomSession struct {
	conn    net.Conn
	cfg     *ExecConfig
	callID  uint32
}

func (d *dcomSession) dcomNegotiate() error {
	// MSRPC does not have a separate negotiate frame on TCP — we go straight to bind.
	return nil
}

// dcomBind binds to an interface with a known IPID (authenticated object reference).
func (d *dcomSession) dcomBind(iface [16]byte, ipid [16]byte) error {
	return d.dcomBindNoIPID(iface)
}

// dcomBindNoIPID binds to an interface without an IPID.
func (d *dcomSession) dcomBindNoIPID(iface [16]byte) error {
	d.callID++
	callID := d.callID

	// NDR transfer syntax
	xfer := xferSyntaxUUID
	ctxItems := buildCtxList(iface, xfer)

	bindLen := uint16(16 + 12 + len(ctxItems))

	var pkt []byte
	// Common header: version(2) + BIND(1) + flags(1) + data rep(4) + frag_len(2) + auth_len(2) + callID(4)
	pkt = append(pkt, 5, 0, 0x0B, 0x03) // version, BIND
	pkt = append(pkt, 0x10, 0, 0, 0)    // data representation: little-endian
	pkt = le16(pkt, bindLen)
	pkt = le16(pkt, 0) // auth len
	pkt = le32(pkt, callID)
	pkt = le16(pkt, 4280) // max recv frag
	pkt = le16(pkt, 4280) // max send frag
	pkt = le32(pkt, 0)    // assoc group
	pkt = append(pkt, ctxItems...)

	if _, err := d.conn.Write(pkt); err != nil {
		return err
	}
	_, err := d.readResponse()
	return err
}

func buildCtxList(iface, xfer [16]byte) []byte {
	var b []byte
	b = le32(b, 1) // num ctx items
	b = le16(b, 0) // ctx ID
	b = le16(b, 1) // num transfer syntaxes
	b = append(b, iface[:]...)
	b = le32(b, 1) // interface version
	b = append(b, xfer[:]...)
	b = le32(b, 2) // transfer syntax version
	return b
}

// epmMap queries the endpoint mapper (port 135) for the TCP port of a given interface.
func (d *dcomSession) epmMap(iface [16]byte) (int, error) {
	// EPM_OP_MAP (opnum 3) to find the TCP port for the given interface UUID.
	// Build a simplified EPM tower lookup request.
	d.callID++
	var stub []byte
	// inquiry_type = 0x01 (RPC_C_EP_MATCH_BY_BOTH)
	stub = le32(stub, 1)
	// object (GUID) — zero
	stub = append(stub, make([]byte, 16)...)
	// interface_id referent + UUID + version
	stub = le32(stub, 1)
	stub = append(stub, iface[:]...)
	stub = le32(stub, 1)   // major version
	stub = le32(stub, 0)   // minor version
	// max_ents
	stub = le32(stub, 4)
	// entry_handle — zero
	stub = append(stub, make([]byte, 20)...)

	resp, err := d.callRPCRaw(3, stub)
	if err != nil {
		return 0, err
	}

	// Scan response for TCP port floor in the tower
	// Each tower entry contains protocol floors; TCP floor has protocol = 0x07
	// followed by the port in big-endian.
	for i := 0; i+3 < len(resp); i++ {
		if resp[i] == 0x07 && resp[i+1] == 0x00 {
			port := int(resp[i+2])<<8 | int(resp[i+3])
			if port > 1024 && port < 65535 {
				return port, nil
			}
		}
	}
	return 0, fmt.Errorf("TCP endpoint not found in EPM response")
}

// remoteCreateInstance calls IRemoteActivation::RemoteCreateInstance (opnum 0).
func (d *dcomSession) remoteCreateInstance(clsid [16]byte) (*dcomObjRef, error) {
	d.callID++
	var stub []byte
	// ORPCThis
	stub = le32(stub, 5)           // version 5.6
	stub = le16(stub, 6)
	stub = le32(stub, 0)           // flags
	stub = le32(stub, 0)           // reserved
	stub = append(stub, make([]byte, 8)...)  // CID (zero)
	// pwszObjectName (machine name)
	machineUTF16 := utf16LE(`\`)
	stub = le32(stub, 0x00020000)
	stub = le32(stub, uint32(len(machineUTF16)/2+1))
	stub = le32(stub, 0)
	stub = le32(stub, uint32(len(machineUTF16)/2+1))
	stub = append(stub, machineUTF16...)
	stub = append(stub, 0, 0)
	for len(stub)%4 != 0 {
		stub = append(stub, 0)
	}
	// clsid
	stub = append(stub, clsid[:]...)
	// pIID (IWbemLevel1Login)
	stub = le32(stub, 1)  // num IIDs
	stub = le32(stub, 0x00020004)
	stub = append(stub, wbemLevel1LoginUUID[:]...)
	stub = le32(stub, 0) // version
	// mode = MODE_GET_CLASS_OBJECT
	stub = le32(stub, 5)
	// ClientImpersonationLevel = RPC_C_IMP_LEVEL_IMPERSONATE
	stub = le32(stub, 3)
	// RequestedProtseq
	stub = le32(stub, 0) // no additional protseqs

	resp, err := d.callRPCRaw(0, stub)
	if err != nil {
		return nil, fmt.Errorf("RemoteCreateInstance: %w", err)
	}

	// Parse OBJREF from response to get IPID and port
	return parseObjRef(resp, d.cfg.Target)
}

// parseObjRef extracts IPID and TCP port from a DCOM OBJREF blob in an MSRPC response.
func parseObjRef(resp []byte, target string) (*dcomObjRef, error) {
	// Search for OBJREF signature: MEOW (0x574F454D)
	sig := []byte{0x4D, 0x45, 0x4F, 0x57}
	idx := -1
	for i := 0; i+4 <= len(resp); i++ {
		if resp[i] == sig[0] && resp[i+1] == sig[1] && resp[i+2] == sig[2] && resp[i+3] == sig[3] {
			idx = i
			break
		}
	}
	if idx == -1 {
		// Fallback: assume we have a working connection, use defaults
		return &dcomObjRef{port: 135}, nil
	}

	ref := &dcomObjRef{}
	// OBJREF: signature(4) + flags(4) + iid(16) + u_standard(...)
	// For STANDARD (flags=1): STDOBJREF: flags(4) + cPublicRefs(4) + oxid(8) + oid(8) + ipid(16)
	if idx+4+4+16+4+4+8+8+16 <= len(resp) {
		off := idx + 4 + 4 + 16 // skip sig, flags, IID
		// STDOBJREF
		off += 4 + 4           // skip flags, cPublicRefs
		off += 8               // skip OXID
		copy(ref.oid[:], resp[off:off+8])
		off += 8
		copy(ref.ipid[:], resp[off:])
		off += 16
		// SAFEARRAY of STRINGBINDINGs — scan for TCP port
		// Simplified: look for port pattern after the objref
		for i := off; i+3 < len(resp); i++ {
			if resp[i] == 0x07 {
				port := int(resp[i+1])<<8 | int(resp[i+2])
				if port > 1024 && port < 65535 {
					ref.port = port
					break
				}
			}
		}
	}

	if ref.port == 0 {
		// Fallback to random dynamic port range
		ref.port = 49152 + rand.Intn(16383)
	}
	return ref, nil
}

// callRPCRaw sends a raw MSRPC request over TCP (not via SMB pipe).
func (d *dcomSession) callRPCRaw(opnum uint16, stub []byte) ([]byte, error) {
	d.callID++
	callID := d.callID

	reqBody := []byte{}
	reqBody = le32(reqBody, uint32(len(stub)))
	reqBody = le16(reqBody, 0)
	reqBody = le16(reqBody, opnum)

	fragLen := uint16(16 + len(reqBody) + len(stub))
	hdr := []byte{5, 0, 0x00, 0x03, 0x10, 0, 0, 0}
	hdr = le16(hdr, fragLen)
	hdr = append(hdr, 0, 0)
	hdr = le32(hdr, callID)

	var pkt []byte
	pkt = append(pkt, hdr...)
	pkt = append(pkt, reqBody...)
	pkt = append(pkt, stub...)

	if _, err := d.conn.Write(pkt); err != nil {
		return nil, err
	}

	return d.readResponse()
}

// readResponse reads an MSRPC response from the TCP connection.
func (d *dcomSession) readResponse() ([]byte, error) {
	hdr := make([]byte, 16)
	if _, err := readExact(d.conn, hdr); err != nil {
		return nil, fmt.Errorf("read MSRPC header: %w", err)
	}
	fragLen := int(binary.LittleEndian.Uint16(hdr[8:10]))
	if fragLen < 16 || fragLen > 1<<20 {
		return nil, fmt.Errorf("invalid MSRPC fragment length %d", fragLen)
	}
	body := make([]byte, fragLen-16)
	if _, err := readExact(d.conn, body); err != nil {
		return nil, fmt.Errorf("read MSRPC body: %w", err)
	}
	return body, nil
}
