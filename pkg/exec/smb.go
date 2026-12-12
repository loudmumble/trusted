package exec

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"time"
	"unicode/utf16"
)

// smbSession holds state for an authenticated SMB2 connection.
type smbSession struct {
	conn      net.Conn
	sessionID uint64
	treeID    uint32
	fileID    [16]byte
	messageID uint64
	cfg       *ExecConfig
}

func dialSMB(cfg *ExecConfig) (*smbSession, error) {
	addr := cfg.Target + ":445"
	conn, err := net.DialTimeout("tcp", addr, cfg.Timeout)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", addr, err)
	}
	conn.SetDeadline(time.Now().Add(cfg.Timeout))
	return &smbSession{conn: conn, cfg: cfg}, nil
}

func (s *smbSession) close() {
	if s.conn != nil {
		s.conn.Close()
	}
}

func (s *smbSession) smb2Header(command uint16) []byte {
	hdr := make([]byte, 64)
	hdr[0] = 0xFE
	hdr[1] = 'S'
	hdr[2] = 'M'
	hdr[3] = 'B'
	binary.LittleEndian.PutUint16(hdr[4:6], 64)
	binary.LittleEndian.PutUint16(hdr[12:14], command)
	binary.LittleEndian.PutUint16(hdr[14:16], 31)
	binary.LittleEndian.PutUint64(hdr[28:36], s.messageID)
	binary.LittleEndian.PutUint32(hdr[36:40], s.treeID)
	binary.LittleEndian.PutUint64(hdr[40:48], s.sessionID)
	s.messageID++
	return hdr
}

func (s *smbSession) negotiate() error {
	hdr := s.smb2Header(0x0000)
	neg := make([]byte, 36+4)
	binary.LittleEndian.PutUint16(neg[0:2], 36)
	binary.LittleEndian.PutUint16(neg[2:4], 2)
	binary.LittleEndian.PutUint16(neg[4:6], 0x01)
	binary.LittleEndian.PutUint16(neg[36:38], 0x0202)
	binary.LittleEndian.PutUint16(neg[38:40], 0x0210)
	pkt := smbPacket(hdr, neg)
	if _, err := s.conn.Write(pkt); err != nil {
		return err
	}
	_, err := readSMB2(s.conn)
	return err
}

func (s *smbSession) sessionSetup() error {
	ntlmNeg := buildSSPNegotiate()
	hdr1 := s.smb2Header(0x0001)
	body1 := make([]byte, 24)
	binary.LittleEndian.PutUint16(body1[0:2], 25)
	secOff := uint16(64 + 24)
	binary.LittleEndian.PutUint16(body1[12:14], secOff)
	binary.LittleEndian.PutUint16(body1[14:16], uint16(len(ntlmNeg)))
	body1 = append(body1, ntlmNeg...)
	if _, err := s.conn.Write(smbPacket(hdr1, body1)); err != nil {
		return err
	}
	resp1, err := readSMB2(s.conn)
	if err != nil {
		return err
	}
	if len(resp1) >= 48 {
		s.sessionID = binary.LittleEndian.Uint64(resp1[40:48])
	}
	if len(resp1) < 64+16 {
		return fmt.Errorf("session setup response too short")
	}
	off := binary.LittleEndian.Uint16(resp1[64+12 : 64+14])
	ln := binary.LittleEndian.Uint16(resp1[64+14 : 64+16])
	if int(off)+int(ln) > len(resp1) {
		return fmt.Errorf("security blob out of range")
	}
	challenge := resp1[off : off+ln]

	auth, err := buildSSPAuthenticate(challenge, s.cfg)
	if err != nil {
		return err
	}
	hdr2 := s.smb2Header(0x0001)
	body2 := make([]byte, 24)
	binary.LittleEndian.PutUint16(body2[0:2], 25)
	binary.LittleEndian.PutUint16(body2[12:14], secOff)
	binary.LittleEndian.PutUint16(body2[14:16], uint16(len(auth)))
	body2 = append(body2, auth...)
	if _, err := s.conn.Write(smbPacket(hdr2, body2)); err != nil {
		return err
	}
	resp2, err := readSMB2(s.conn)
	if err != nil {
		return err
	}
	if len(resp2) >= 48 {
		s.sessionID = binary.LittleEndian.Uint64(resp2[40:48])
	}
	return nil
}

func (s *smbSession) treeConnect(share string) error {
	path := fmt.Sprintf(`\\%s\%s`, s.cfg.Target, share)
	pathU := utf16LE(path)
	hdr := s.smb2Header(0x0003)
	body := make([]byte, 8)
	binary.LittleEndian.PutUint16(body[0:2], 9)
	binary.LittleEndian.PutUint16(body[4:6], uint16(64+8))
	binary.LittleEndian.PutUint16(body[6:8], uint16(len(pathU)))
	body = append(body, pathU...)
	if _, err := s.conn.Write(smbPacket(hdr, body)); err != nil {
		return err
	}
	resp, err := readSMB2(s.conn)
	if err != nil {
		return err
	}
	if len(resp) >= 40 {
		s.treeID = binary.LittleEndian.Uint32(resp[36:40])
	}
	return nil
}

func (s *smbSession) createPipe(name string) error {
	nameU := utf16LE(name)
	hdr := s.smb2Header(0x0005)
	body := make([]byte, 57)
	binary.LittleEndian.PutUint16(body[0:2], 57)
	binary.LittleEndian.PutUint32(body[24:28], 0x001F01FF)
	binary.LittleEndian.PutUint32(body[32:36], 0x07)
	binary.LittleEndian.PutUint32(body[36:40], 0x01)
	binary.LittleEndian.PutUint32(body[40:44], 0x00400040)
	binary.LittleEndian.PutUint16(body[44:46], uint16(64+57))
	binary.LittleEndian.PutUint16(body[46:48], uint16(len(nameU)))
	body = append(body, nameU...)
	if _, err := s.conn.Write(smbPacket(hdr, body)); err != nil {
		return err
	}
	resp, err := readSMB2(s.conn)
	if err != nil {
		return err
	}
	if len(resp) >= 144 {
		copy(s.fileID[:], resp[128:144])
	}
	return nil
}

// createFile opens/creates a file on the current share for writing.
func (s *smbSession) createFile(name string) error {
	nameU := utf16LE(name)
	hdr := s.smb2Header(0x0005)
	body := make([]byte, 57)
	binary.LittleEndian.PutUint16(body[0:2], 57)
	binary.LittleEndian.PutUint32(body[24:28], 0x00120116) // READ+WRITE+DELETE
	binary.LittleEndian.PutUint32(body[28:32], 0x00000007) // SHARE_READ|WRITE|DELETE
	binary.LittleEndian.PutUint32(body[32:36], 0x02)       // CREATE_ALWAYS
	binary.LittleEndian.PutUint32(body[36:40], 0x20)       // FILE_ATTRIBUTE_ARCHIVE
	binary.LittleEndian.PutUint16(body[44:46], uint16(64+57))
	binary.LittleEndian.PutUint16(body[46:48], uint16(len(nameU)))
	body = append(body, nameU...)
	if _, err := s.conn.Write(smbPacket(hdr, body)); err != nil {
		return err
	}
	resp, err := readSMB2(s.conn)
	if err != nil {
		return err
	}
	if len(resp) >= 144 {
		copy(s.fileID[:], resp[128:144])
	}
	return nil
}

// openFileRead opens a file for reading on the current share.
func (s *smbSession) openFileRead(name string) error {
	nameU := utf16LE(name)
	hdr := s.smb2Header(0x0005)
	body := make([]byte, 57)
	binary.LittleEndian.PutUint16(body[0:2], 57)
	binary.LittleEndian.PutUint32(body[24:28], 0x00100081) // GENERIC_READ
	binary.LittleEndian.PutUint32(body[28:32], 0x07)
	binary.LittleEndian.PutUint32(body[36:40], 0x01)       // OPEN_EXISTING
	binary.LittleEndian.PutUint32(body[40:44], 0x00000040)
	binary.LittleEndian.PutUint16(body[44:46], uint16(64+57))
	binary.LittleEndian.PutUint16(body[46:48], uint16(len(nameU)))
	body = append(body, nameU...)
	if _, err := s.conn.Write(smbPacket(hdr, body)); err != nil {
		return err
	}
	resp, err := readSMB2(s.conn)
	if err != nil {
		return err
	}
	if len(resp) >= 144 {
		copy(s.fileID[:], resp[128:144])
	}
	return nil
}

// writeFile writes all data to the currently open file (fileID).
func (s *smbSession) writeFile(data []byte) error {
	const chunk = 65000
	for off := 0; off < len(data); off += chunk {
		end := off + chunk
		if end > len(data) {
			end = len(data)
		}
		slice := data[off:end]
		hdr := s.smb2Header(0x0009)
		body := make([]byte, 49)
		binary.LittleEndian.PutUint16(body[0:2], 49)
		binary.LittleEndian.PutUint16(body[2:4], uint16(64+49))
		binary.LittleEndian.PutUint32(body[4:8], uint32(len(slice)))
		binary.LittleEndian.PutUint64(body[8:16], uint64(off))
		copy(body[16:32], s.fileID[:])
		body = append(body, slice...)
		if _, err := s.conn.Write(smbPacket(hdr, body)); err != nil {
			return err
		}
		if _, err := readSMB2(s.conn); err != nil {
			return err
		}
	}
	return nil
}

// readFileChunk reads up to maxBytes from the currently open file.
func (s *smbSession) readFileChunk(maxBytes uint32) ([]byte, error) {
	hdr := s.smb2Header(0x0008)
	body := make([]byte, 49)
	binary.LittleEndian.PutUint16(body[0:2], 49)
	binary.LittleEndian.PutUint32(body[4:8], maxBytes)
	copy(body[16:32], s.fileID[:])
	if _, err := s.conn.Write(smbPacket(hdr, body)); err != nil {
		return nil, err
	}
	resp, err := readSMB2(s.conn)
	if err != nil {
		return nil, err
	}
	if len(resp) < 80 {
		return nil, fmt.Errorf("read response too short")
	}
	dataLen := binary.LittleEndian.Uint32(resp[64+4 : 64+8])
	end := 80 + int(dataLen)
	if end > len(resp) {
		end = len(resp)
	}
	return resp[80:end], nil
}

// readFileAll reads complete file content (up to 10 MB).
func (s *smbSession) readFileAll() ([]byte, error) {
	var out []byte
	for len(out) < 10*1024*1024 {
		chunk, err := s.readFileChunk(65536)
		if err != nil || len(chunk) == 0 {
			break
		}
		out = append(out, chunk...)
	}
	return out, nil
}

// closeHandle sends SMB2 Close for the current fileID.
func (s *smbSession) closeHandle() {
	hdr := s.smb2Header(0x0006)
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:2], 24)
	copy(body[8:24], s.fileID[:])
	s.conn.Write(smbPacket(hdr, body)) //nolint:errcheck
	readSMB2(s.conn)                   //nolint:errcheck
}

// deleteRemoteFile marks a file for deletion via SMB2 SetInfo FileDispositionInformation.
func (s *smbSession) deleteRemoteFile(name string) {
	if err := s.openFileRead(name); err != nil {
		return
	}
	hdr := s.smb2Header(0x0011) // SET_INFO
	body := make([]byte, 32)
	binary.LittleEndian.PutUint16(body[0:2], 33)
	body[2] = 0x01 // FILE_INFO_CLASS
	body[3] = 13   // FileDispositionInformation
	binary.LittleEndian.PutUint32(body[4:8], 1)
	binary.LittleEndian.PutUint16(body[8:10], uint16(64+32))
	copy(body[16:32], s.fileID[:])
	body = append(body, 0x01) // DeletePending = true
	s.conn.Write(smbPacket(hdr, body)) //nolint:errcheck
	readSMB2(s.conn)                   //nolint:errcheck
	s.closeHandle()
}

func (s *smbSession) writePipe(data []byte) error {
	hdr := s.smb2Header(0x0009)
	body := make([]byte, 49)
	binary.LittleEndian.PutUint16(body[0:2], 49)
	binary.LittleEndian.PutUint16(body[2:4], uint16(64+49))
	binary.LittleEndian.PutUint32(body[4:8], uint32(len(data)))
	copy(body[16:32], s.fileID[:])
	body = append(body, data...)
	_, err := s.conn.Write(smbPacket(hdr, body))
	return err
}

func (s *smbSession) readPipe() ([]byte, error) {
	hdr := s.smb2Header(0x0008)
	body := make([]byte, 49)
	binary.LittleEndian.PutUint16(body[0:2], 49)
	binary.LittleEndian.PutUint32(body[4:8], 65536)
	copy(body[16:32], s.fileID[:])
	if _, err := s.conn.Write(smbPacket(hdr, body)); err != nil {
		return nil, err
	}
	return readSMB2(s.conn)
}

// --- Wire helpers ---

func smbPacket(header, body []byte) []byte {
	total := len(header) + len(body)
	nb := []byte{0x00, byte(total >> 16), byte(total >> 8), byte(total)}
	out := make([]byte, 0, 4+len(header)+len(body))
	out = append(out, nb...)
	out = append(out, header...)
	return append(out, body...)
}

func readSMB2(conn net.Conn) ([]byte, error) {
	nb := make([]byte, 4)
	if _, err := readExact(conn, nb); err != nil {
		return nil, fmt.Errorf("NetBIOS header: %w", err)
	}
	length := int(nb[1])<<16 | int(nb[2])<<8 | int(nb[3])
	if length <= 0 || length > 1<<20 {
		return nil, fmt.Errorf("invalid SMB response length %d", length)
	}
	data := make([]byte, length)
	if _, err := readExact(conn, data); err != nil {
		return nil, fmt.Errorf("SMB body: %w", err)
	}
	if len(data) >= 12 {
		status := binary.LittleEndian.Uint32(data[8:12])
		// STATUS_MORE_PROCESSING_REQUIRED is expected during NTLM auth
		if status != 0 && status != 0xC0000016 {
			return data, fmt.Errorf("SMB status 0x%08X", status)
		}
	}
	return data, nil
}

func readExact(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func utf16LE(s string) []byte {
	runes := utf16.Encode([]rune(s))
	out := make([]byte, len(runes)*2)
	for i, r := range runes {
		binary.LittleEndian.PutUint16(out[i*2:], r)
	}
	return out
}

func le32(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}

func le16(b []byte, v uint16) []byte {
	return append(b, byte(v), byte(v>>8))
}

func randName(prefix string) string {
	return fmt.Sprintf("%s%04d", prefix, rand.Intn(9999)+1)
}

// --- DCE/RPC helpers ---

var scmUUID = [16]byte{
	0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35,
	0xad, 0x32, 0x98, 0xf0, 0x38, 0x00, 0x10, 0x03,
}

var xferSyntaxUUID = [16]byte{
	0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11,
	0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
}

func rpcBind(s *smbSession, iface [16]byte) error {
	callID := rand.Uint32()

	ctxList := make([]byte, 4)
	ctxList[0] = 1 // num ctx items
	// ctx item 0
	ctxList = append(ctxList, 0, 0) // context ID = 0
	ctxList = append(ctxList, 1, 0) // 1 transfer syntax
	ctxList = append(ctxList, iface[:]...)
	ctxList = le32(ctxList, 1) // interface version
	ctxList = append(ctxList, xferSyntaxUUID[:]...)
	ctxList = le32(ctxList, 2) // transfer syntax version

	fragLen := uint16(16 + 12 + len(ctxList))
	hdr := []byte{5, 0, 0x0B, 0x03, 0x10, 0, 0, 0}
	hdr = le16(hdr, fragLen)
	hdr = append(hdr, 0, 0) // auth len
	hdr = le32(hdr, callID)

	bind := []byte{}
	bind = le16(bind, 4280) // max recv frag
	bind = le16(bind, 4280) // max send frag
	bind = le32(bind, 0)    // assoc group
	bind = append(bind, ctxList...)

	var rpc []byte
	rpc = append(rpc, hdr...)
	rpc = append(rpc, bind...)

	if err := s.writePipe(rpc); err != nil {
		return err
	}
	_, err := s.readPipe()
	return err
}

func callRPC(s *smbSession, opnum uint16, stub []byte) ([]byte, error) {
	callID := rand.Uint32()

	// REQUEST header (after common RPC header)
	reqBody := []byte{}
	reqBody = le32(reqBody, uint32(len(stub))) // alloc hint
	reqBody = le16(reqBody, 0)                 // context ID
	reqBody = le16(reqBody, opnum)             // opnum

	fragLen := uint16(16 + len(reqBody) + len(stub))
	hdr := []byte{5, 0, 0x00, 0x03, 0x10, 0, 0, 0}
	hdr = le16(hdr, fragLen)
	hdr = append(hdr, 0, 0) // auth len
	hdr = le32(hdr, callID)

	var rpc []byte
	rpc = append(rpc, hdr...)
	rpc = append(rpc, reqBody...)
	rpc = append(rpc, stub...)

	if err := s.writePipe(rpc); err != nil {
		return nil, err
	}
	return s.readPipe()
}
