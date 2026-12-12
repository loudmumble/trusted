package acl

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// Well-known SID aliases used in SDDL shorthand.
var wellKnownSIDs = map[string]string{
	"DA": "S-1-5-21-DOMAIN-512",  // Domain Admins
	"DU": "S-1-5-21-DOMAIN-513",  // Domain Users
	"DC": "S-1-5-21-DOMAIN-515",  // Domain Computers
	"DD": "S-1-5-21-DOMAIN-516",  // Domain Controllers
	"SA": "S-1-5-21-DOMAIN-518",  // Schema Admins
	"EA": "S-1-5-21-DOMAIN-519",  // Enterprise Admins
	"RS": "S-1-5-21-DOMAIN-553",  // RAS and IAS Servers
	"BA": "S-1-5-32-544",         // BUILTIN\Administrators
	"BU": "S-1-5-32-545",         // BUILTIN\Users
	"BG": "S-1-5-32-546",         // BUILTIN\Guests
	"PU": "S-1-5-32-547",         // Power Users
	"AU": "S-1-5-11",             // Authenticated Users
	"WD": "S-1-1-0",              // Everyone (World)
	"SY": "S-1-5-18",             // Local System
	"LS": "S-1-5-19",             // Local Service
	"NS": "S-1-5-20",             // Network Service
	"LA": "S-1-5-21-DOMAIN-500",  // Local Administrator
	"LG": "S-1-5-21-DOMAIN-501",  // Local Guest
	"IU": "S-1-5-4",              // Interactive User
	"NU": "S-1-5-2",              // Network User
	"SU": "S-1-5-6",              // Service User
	"CO": "S-1-3-0",              // Creator Owner
	"CG": "S-1-3-1",              // Creator Group
	"RD": "S-1-5-32-555",         // Remote Desktop Users
	"NO": "S-1-5-32-556",         // Network Configuration Operators
	"MU": "S-1-5-32-558",         // Performance Monitor Users
	"RC": "S-1-5-12",             // Restricted Code
	"ED": "S-1-5-9",              // Enterprise Domain Controllers
	"PS": "S-1-5-10",             // Principal Self
	"OW": "S-1-3-4",              // Owner Rights
	"ER": "S-1-5-32-573",         // Event Log Readers
	"CD": "S-1-5-32-574",         // Certificate Service DCOM Access
	"RA": "S-1-5-32-575",         // RDS Remote Access Servers
	"ES": "S-1-5-32-576",         // RDS Endpoint Servers
	"MS": "S-1-5-32-577",         // RDS Management Servers
	"HA": "S-1-5-32-578",         // Hyper-V Administrators
	"CN": "S-1-5-32-579",         // Access Control Assistance Operators
	"AA": "S-1-5-32-579",         // Account Operators — note: same
	"RM": "S-1-5-32-580",         // Remote Management Users
}

// encodeSID converts a SID string (S-1-5-21-...) to its binary representation.
func encodeSID(sid string) ([]byte, error) {
	if !strings.HasPrefix(sid, "S-") {
		if full, ok := wellKnownSIDs[sid]; ok {
			if strings.Contains(full, "DOMAIN") {
				return nil, fmt.Errorf("SID alias %q is domain-relative and requires a concrete domain SID (e.g. S-1-5-21-<domain>-512); pass a full SID instead", sid)
			}
			sid = full
		} else {
			return nil, fmt.Errorf("invalid SID format: %q", sid)
		}
	}

	parts := strings.Split(sid, "-")
	if len(parts) < 3 {
		return nil, fmt.Errorf("SID too short: %q", sid)
	}

	// parts[0] = "S", parts[1] = revision, parts[2] = authority, parts[3:] = sub-authorities
	revision, err := strconv.ParseUint(parts[1], 10, 8)
	if err != nil {
		return nil, fmt.Errorf("invalid SID revision: %w", err)
	}
	authority, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("invalid SID authority: %w", err)
	}
	subCount := len(parts) - 3
	buf := make([]byte, 8+subCount*4)
	buf[0] = byte(revision)
	buf[1] = byte(subCount)
	// 6-byte big-endian identifier authority
	for i := 0; i < 6; i++ {
		buf[7-i] = byte(authority >> (uint(i) * 8))
	}
	for i, sp := range parts[3:] {
		sa, err := strconv.ParseUint(sp, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("domain-relative SID placeholder in %q; provide a full SID with actual domain sub-authorities", sid)
		}
		binary.LittleEndian.PutUint32(buf[8+i*4:], uint32(sa))
	}
	return buf, nil
}

// decodeSID converts binary SID data to its S-1-... string representation.
func decodeSID(data []byte) (string, error) {
	if len(data) < 8 {
		return "", fmt.Errorf("SID too short")
	}
	revision := data[0]
	subCount := int(data[1])
	if len(data) < 8+subCount*4 {
		return "", fmt.Errorf("SID data truncated")
	}
	var authority uint64
	for i := 0; i < 6; i++ {
		authority = (authority << 8) | uint64(data[2+i])
	}
	sb := strings.Builder{}
	sb.WriteString(fmt.Sprintf("S-%d-%d", revision, authority))
	for i := 0; i < subCount; i++ {
		sa := binary.LittleEndian.Uint32(data[8+i*4:])
		sb.WriteString(fmt.Sprintf("-%d", sa))
	}
	return sb.String(), nil
}

// ExpandSIDAlias expands an SDDL well-known SID alias or returns the input unchanged.
func ExpandSIDAlias(s string) string {
	if full, ok := wellKnownSIDs[s]; ok {
		return full
	}
	return s
}

// parseGUID parses a GUID string in {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx} format.
func parseGUID(g string) ([]byte, error) {
	g = strings.Trim(g, "{}")
	g = strings.ReplaceAll(g, "-", "")
	if len(g) != 32 {
		return nil, fmt.Errorf("invalid GUID length %d: %q", len(g), g)
	}
	raw, err := hex.DecodeString(g)
	if err != nil {
		return nil, fmt.Errorf("invalid GUID hex: %w", err)
	}
	// Convert to Windows mixed-endian GUID: Data1(4LE) Data2(2LE) Data3(2LE) Data4(8 BE)
	out := make([]byte, 16)
	out[0] = raw[3]; out[1] = raw[2]; out[2] = raw[1]; out[3] = raw[0]
	out[4] = raw[5]; out[5] = raw[4]
	out[6] = raw[7]; out[7] = raw[6]
	copy(out[8:], raw[8:])
	return out, nil
}

// formatGUIDBytes formats a binary Windows GUID as {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}.
func formatGUIDBytes(b []byte) string {
	if len(b) < 16 {
		return ""
	}
	// Reverse Data1, Data2, Data3 endianness
	return fmt.Sprintf("{%08x-%04x-%04x-%04x-%012x}",
		uint32(b[3])<<24|uint32(b[2])<<16|uint32(b[1])<<8|uint32(b[0]),
		uint16(b[5])<<8|uint16(b[4]),
		uint16(b[7])<<8|uint16(b[6]),
		b[8:10],
		b[10:16],
	)
}
