package exec

import (
	"crypto/hmac"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"strings"
	"time"
)

func buildSSPNegotiate() []byte {
	msg := make([]byte, 32)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 1)
	binary.LittleEndian.PutUint32(msg[12:16], 0x00088207)
	return msg
}

func buildSSPAuthenticate(challenge []byte, cfg *ExecConfig) ([]byte, error) {
	if len(challenge) < 32 {
		return nil, fmt.Errorf("NTLM challenge too short (%d bytes)", len(challenge))
	}
	if string(challenge[0:8]) != "NTLMSSP\x00" {
		return nil, fmt.Errorf("invalid NTLM signature")
	}
	if binary.LittleEndian.Uint32(challenge[8:12]) != 2 {
		return nil, fmt.Errorf("expected NTLM Type 2, got %d", binary.LittleEndian.Uint32(challenge[8:12]))
	}

	serverChallenge := challenge[24:32]

	var targetInfo []byte
	if len(challenge) >= 48 {
		tiLen := binary.LittleEndian.Uint16(challenge[40:42])
		tiOff := binary.LittleEndian.Uint32(challenge[44:48])
		if tiOff > 0 && tiLen > 0 && int(tiOff)+int(tiLen) <= len(challenge) {
			targetInfo = challenge[tiOff : tiOff+uint32(tiLen)]
		}
	}

	ntHash, err := getNTHash(cfg)
	if err != nil {
		return nil, err
	}

	identity := utf16LE(strings.ToUpper(cfg.Username) + cfg.Domain)
	ntlmv2Key := hmacMD5(ntHash, identity)

	clientChallenge := make([]byte, 8)
	rand.Read(clientChallenge)

	ts := ntTimestamp(time.Now())
	var blob []byte
	blob = append(blob, 0x01, 0x01, 0x00, 0x00) // Signature
	blob = append(blob, 0x00, 0x00, 0x00, 0x00) // Reserved
	blob = append(blob, ts...)
	blob = append(blob, clientChallenge...)
	blob = append(blob, 0x00, 0x00, 0x00, 0x00) // Reserved
	blob = append(blob, targetInfo...)
	blob = append(blob, 0x00, 0x00, 0x00, 0x00) // End

	ntProof := hmacMD5(ntlmv2Key, append(serverChallenge, blob...))
	ntResponse := append(ntProof, blob...)

	lmProof := hmacMD5(ntlmv2Key, append(serverChallenge, clientChallenge...))
	lmResponse := append(lmProof, clientChallenge...)

	domainU := utf16LE(cfg.Domain)
	userU := utf16LE(cfg.Username)
	wsU := utf16LE("WORKSTATION")

	const hdrSize = 72
	domOff := uint32(hdrSize)
	userOff := domOff + uint32(len(domainU))
	wsOff := userOff + uint32(len(userU))
	lmOff := wsOff + uint32(len(wsU))
	ntOff := lmOff + uint32(len(lmResponse))

	msg := make([]byte, hdrSize)
	copy(msg[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:12], 3)

	putField := func(off, length int, dataOff uint32) {
		binary.LittleEndian.PutUint16(msg[off:], uint16(length))
		binary.LittleEndian.PutUint16(msg[off+2:], uint16(length))
		binary.LittleEndian.PutUint32(msg[off+4:], dataOff)
	}
	putField(12, len(lmResponse), lmOff)
	putField(20, len(ntResponse), ntOff)
	putField(28, len(domainU), domOff)
	putField(36, len(userU), userOff)
	putField(44, len(wsU), wsOff)
	binary.LittleEndian.PutUint32(msg[60:64], 0x00088203)

	msg = append(msg, domainU...)
	msg = append(msg, userU...)
	msg = append(msg, wsU...)
	msg = append(msg, lmResponse...)
	msg = append(msg, ntResponse...)
	return msg, nil
}

func getNTHash(cfg *ExecConfig) ([]byte, error) {
	if cfg.Hash != "" {
		clean := strings.TrimPrefix(strings.ToLower(cfg.Hash), "aad3b435b51404eeaad3b435b51404ee:")
		h, err := hex.DecodeString(clean)
		if err != nil {
			return nil, fmt.Errorf("decode NT hash: %w", err)
		}
		if len(h) != 16 {
			return nil, fmt.Errorf("NT hash must be 16 bytes (32 hex chars), got %d", len(h))
		}
		return h, nil
	}
	return md4(utf16LE(cfg.Password)), nil
}

func hmacMD5(key, data []byte) []byte {
	mac := hmac.New(md5.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func ntTimestamp(t time.Time) []byte {
	epoch := time.Date(1601, 1, 1, 0, 0, 0, 0, time.UTC)
	ft := uint64(t.Sub(epoch).Nanoseconds() / 100)
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, ft)
	return b
}

// md4 computes the MD4 hash of data using an inline pure-Go implementation.
// MD4 is only used for computing NT password hashes; no external dependency needed.
func md4(data []byte) []byte {
	var x [16]uint32
	var digest [4]uint32
	digest[0] = 0x67452301
	digest[1] = 0xEFCDAB89
	digest[2] = 0x98BADCFE
	digest[3] = 0x10325476

	msgLen := len(data)
	data = append(data, 0x80)
	for len(data)%64 != 56 {
		data = append(data, 0)
	}
	bitLen := uint64(msgLen) * 8
	var lenBytes [8]byte
	binary.LittleEndian.PutUint64(lenBytes[:], bitLen)
	data = append(data, lenBytes[:]...)

	for i := 0; i < len(data); i += 64 {
		for j := 0; j < 16; j++ {
			x[j] = binary.LittleEndian.Uint32(data[i+j*4:])
		}
		a, b, c, d := digest[0], digest[1], digest[2], digest[3]

		f := func(u, v, w uint32) uint32 { return (u & v) | (^u & w) }
		g := func(u, v, w uint32) uint32 { return (u & v) | (u & w) | (v & w) }
		h := func(u, v, w uint32) uint32 { return u ^ v ^ w }
		rol := func(n uint32, s uint) uint32 { return (n << s) | (n >> (32 - s)) }

		// Round 1: words 0-15 in order, rotations {3,7,11,19} — RFC 1320 §3.3
		r1s := []uint{3, 7, 11, 19}
		for j := 0; j < 16; j++ {
			a = rol(a+f(b, c, d)+x[j], r1s[j%4])
			a, b, c, d = d, a, b, c
		}
		// Round 2: words {0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15}, rotations {3,5,9,13}
		r2s := []uint{3, 5, 9, 13}
		for j, ki := range []int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15} {
			a = rol(a+g(b, c, d)+x[ki]+0x5A827999, r2s[j%4])
			a, b, c, d = d, a, b, c
		}
		// Round 3: words {0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15}, rotations {3,9,11,15}
		r3s := []uint{3, 9, 11, 15}
		for j, ki := range []int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15} {
			a = rol(a+h(b, c, d)+x[ki]+0x6ED9EBA1, r3s[j%4])
			a, b, c, d = d, a, b, c
		}

		digest[0] += a
		digest[1] += b
		digest[2] += c
		digest[3] += d
	}

	out := make([]byte, 16)
	for i, v := range digest {
		binary.LittleEndian.PutUint32(out[i*4:], v)
	}
	return out
}
