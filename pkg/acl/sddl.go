package acl

import (
	"fmt"
	"strconv"
	"strings"
)

// SDDL access right aliases (subset of the full list per MS-DTYP §2.5.3.2).
var sddlRights = map[string]uint32{
	"GA": GenericAll,
	"GX": GenericExecute,
	"GW": GenericWrite,
	"GR": GenericRead,
	"SD": Delete,
	"RC": ReadControl,
	"WD": WriteDACL,
	"WO": WriteOwner,

	// AD rights
	"CC": ADSRightCreateChild,
	"DC": ADSRightDeleteChild,
	"LC": ADSRightListChildren,
	"SW": ADSRightSelf,
	"RP": ADSRightReadProp,
	"WP": ADSRightWriteProp,
	"DT": ADSRightDeleteTree,
	"LO": ADSRightListObject,
	"CR": ADSRightExtendedRight,

	"FA": FullControl,
	"FR": 0x001200A9,
	"FW": 0x00120116,
	"FX": 0x001200A0,
}

var sddlRightsReverse map[uint32]string

func init() {
	sddlRightsReverse = make(map[uint32]string, len(sddlRights))
	for k, v := range sddlRights {
		sddlRightsReverse[v] = k
	}
}

var sddlACETypes = map[string]ACEType{
	"A":  ACETypeAllow,
	"D":  ACETypeDeny,
	"AU": ACETypeAudit,
	"OA": ACETypeAllowObject,
	"OD": ACETypeDenyObject,
}

var sddlACETypesReverse = map[ACEType]string{
	ACETypeAllow:       "A",
	ACETypeDeny:        "D",
	ACETypeAudit:       "AU",
	ACETypeAllowObject: "OA",
	ACETypeDenyObject:  "OD",
}

var sddlACEFlags = map[string]ACEFlag{
	"OI": ACEFlagObjectInherit,
	"CI": ACEFlagContainerInherit,
	"NP": ACEFlagNoPropagateInherit,
	"IO": ACEFlagInheritOnly,
	"ID": ACEFlagInherited,
	"SA": ACEFlagSuccessAudit,
	"FA": ACEFlagFailureAudit,
}

// parseSddlString parses an SDDL string into a SecurityDescriptor.
//
// Format: O:owner G:group D:dacl_flags(aces) S:sacl_flags(aces)
func parseSddlString(sddl string) (*SecurityDescriptor, error) {
	sd := &SecurityDescriptor{}
	s := sddl

	for len(s) > 0 {
		if len(s) < 2 {
			break
		}
		tag := s[:2]
		s = s[2:]
		switch tag {
		case "O:":
			sid, rest := parseSSDLSID(s)
			sd.Owner = ExpandSIDAlias(sid)
			s = rest
		case "G:":
			sid, rest := parseSSDLSID(s)
			sd.Group = ExpandSIDAlias(sid)
			s = rest
		case "D:":
			dacl, rest, err := parseSddlACL(s)
			if err != nil {
				return nil, fmt.Errorf("DACL: %w", err)
			}
			sd.DACL = dacl
			s = rest
		case "S:":
			sacl, rest, err := parseSddlACL(s)
			if err != nil {
				return nil, fmt.Errorf("SACL: %w", err)
			}
			sd.SACL = sacl
			s = rest
		default:
			s = s[1:] // skip unknown
		}
	}
	return sd, nil
}

// parseSddlACL parses "flags(ace)(ace)..." and returns the DACL and remaining string.
func parseSddlACL(s string) (*DACL, string, error) {
	acl := &DACL{Revision: 4}
	// Skip optional flags before first '('
	for len(s) > 0 && s[0] != '(' && s[0] != 'O' && s[0] != 'G' && s[0] != 'D' && s[0] != 'S' {
		s = s[1:]
	}
	for len(s) > 0 && s[0] == '(' {
		s = s[1:] // consume '('
		end := strings.Index(s, ")")
		if end == -1 {
			return nil, s, fmt.Errorf("missing closing ')' in ACE")
		}
		aceStr := s[:end]
		s = s[end+1:]
		ace, err := parseSddlACE(aceStr)
		if err != nil {
			return nil, s, err
		}
		acl.ACEs = append(acl.ACEs, ace)
	}
	return acl, s, nil
}

// parseSddlACE parses an ACE string: type;flags;rights;objguid;inhguid;sid
func parseSddlACE(s string) (ACE, error) {
	parts := strings.Split(s, ";")
	if len(parts) < 3 {
		return ACE{}, fmt.Errorf("ACE must have at least 3 fields (got %d): %q", len(parts), s)
	}
	ace := ACE{}

	// Type
	t, ok := sddlACETypes[strings.ToUpper(parts[0])]
	if !ok {
		return ace, fmt.Errorf("unknown ACE type %q", parts[0])
	}
	ace.Type = t

	// Flags
	flagStr := strings.ToUpper(parts[1])
	for i := 0; i+1 < len(flagStr); i += 2 {
		f, ok := sddlACEFlags[flagStr[i:i+2]]
		if ok {
			ace.Flags |= f
		}
	}

	// Rights — may be hex or named
	rightsStr := parts[2]
	if strings.HasPrefix(rightsStr, "0x") || strings.HasPrefix(rightsStr, "0X") {
		v, err := strconv.ParseUint(rightsStr[2:], 16, 32)
		if err != nil {
			return ace, fmt.Errorf("invalid hex rights %q: %w", rightsStr, err)
		}
		ace.AccessMask = uint32(v)
	} else {
		// Named rights: may be concatenated (e.g. "RPWP" = RP+WP)
		for i := 0; i+1 < len(rightsStr); i += 2 {
			r, ok := sddlRights[rightsStr[i:i+2]]
			if ok {
				ace.AccessMask |= r
			}
		}
	}

	if len(parts) >= 4 {
		ace.ObjectGUID = parts[3]
	}
	if len(parts) >= 5 {
		ace.InheritGUID = parts[4]
	}
	if len(parts) >= 6 {
		ace.SID = ExpandSIDAlias(parts[5])
	}
	return ace, nil
}

// parseSSDLSID reads a SID (either alias or S-...) from the start of s and
// returns the SID and the remaining string.
func parseSSDLSID(s string) (string, string) {
	// Check for well-known 2-char alias
	if len(s) >= 2 {
		candidate := s[:2]
		if _, ok := wellKnownSIDs[candidate]; ok {
			// Make sure next char is not a digit (to avoid partial match in a full SID)
			if len(s) == 2 || (s[2] != '-' && (s[2] < '0' || s[2] > '9')) {
				return candidate, s[2:]
			}
		}
	}
	// Full SID: S-1-...
	end := 0
	for end < len(s) && (s[end] == 'S' || s[end] == '-' || (s[end] >= '0' && s[end] <= '9')) {
		end++
	}
	return s[:end], s[end:]
}

// buildSddlString serializes a SecurityDescriptor to an SDDL string.
func buildSddlString(sd *SecurityDescriptor) string {
	var sb strings.Builder
	if sd.Owner != "" {
		sb.WriteString("O:")
		sb.WriteString(sidToSddl(sd.Owner))
	}
	if sd.Group != "" {
		sb.WriteString("G:")
		sb.WriteString(sidToSddl(sd.Group))
	}
	if sd.DACL != nil {
		sb.WriteString("D:")
		sb.WriteString(aclToSddl(sd.DACL))
	}
	if sd.SACL != nil {
		sb.WriteString("S:")
		sb.WriteString(aclToSddl(sd.SACL))
	}
	return sb.String()
}

func aclToSddl(acl *DACL) string {
	var sb strings.Builder
	for _, ace := range acl.ACEs {
		sb.WriteByte('(')
		// Type
		if t, ok := sddlACETypesReverse[ace.Type]; ok {
			sb.WriteString(t)
		} else {
			sb.WriteString(fmt.Sprintf("0x%02X", byte(ace.Type)))
		}
		sb.WriteByte(';')
		// Flags
		for fs, fv := range sddlACEFlags {
			if ace.Flags&fv != 0 {
				sb.WriteString(fs)
			}
		}
		sb.WriteByte(';')
		// Rights
		if r, ok := sddlRightsReverse[ace.AccessMask]; ok {
			sb.WriteString(r)
		} else {
			sb.WriteString(fmt.Sprintf("0x%08X", ace.AccessMask))
		}
		sb.WriteByte(';')
		sb.WriteString(ace.ObjectGUID)
		sb.WriteByte(';')
		sb.WriteString(ace.InheritGUID)
		sb.WriteByte(';')
		sb.WriteString(sidToSddl(ace.SID))
		sb.WriteByte(')')
	}
	return sb.String()
}

func sidToSddl(sid string) string {
	// Return alias if we know it
	for alias, full := range wellKnownSIDs {
		if full == sid {
			return alias
		}
	}
	return sid
}
