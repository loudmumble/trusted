// Package acl provides SDDL parsing/building, a SetACL.exe-equivalent LDAP ACL
// editor, and a library of known-working AD security descriptor templates.
package acl

import (
	"encoding/binary"
	"fmt"
)

// ACEType defines the access control entry type.
type ACEType byte

const (
	ACETypeAllow        ACEType = 0x00 // ACCESS_ALLOWED_ACE_TYPE
	ACETypeDeny         ACEType = 0x01 // ACCESS_DENIED_ACE_TYPE
	ACETypeAudit        ACEType = 0x02 // SYSTEM_AUDIT_ACE_TYPE
	ACETypeAllowObject  ACEType = 0x05 // ACCESS_ALLOWED_OBJECT_ACE_TYPE
	ACETypeDenyObject   ACEType = 0x06 // ACCESS_DENIED_OBJECT_ACE_TYPE
)

// ACEFlag bitmask for ACE header flags.
type ACEFlag byte

const (
	ACEFlagObjectInherit      ACEFlag = 0x01 // OI
	ACEFlagContainerInherit   ACEFlag = 0x02 // CI
	ACEFlagNoPropagateInherit ACEFlag = 0x04 // NP
	ACEFlagInheritOnly        ACEFlag = 0x08 // IO
	ACEFlagInherited          ACEFlag = 0x10 // ID
	ACEFlagSuccessAudit       ACEFlag = 0x40 // SA
	ACEFlagFailureAudit       ACEFlag = 0x80 // FA
)

// Standard access mask constants for Active Directory objects.
const (
	// Generic rights
	GenericRead    uint32 = 0x80000000
	GenericWrite   uint32 = 0x40000000
	GenericExecute uint32 = 0x20000000
	GenericAll     uint32 = 0x10000000

	// Standard rights
	Delete       uint32 = 0x00010000
	ReadControl  uint32 = 0x00020000
	WriteDACL    uint32 = 0x00040000
	WriteOwner   uint32 = 0x00080000
	Synchronize  uint32 = 0x00100000

	// AD-specific rights (ADS_RIGHT_*)
	ADSRightDelete          uint32 = 0x00010000
	ADSRightReadControl     uint32 = 0x00020000
	ADSRightWriteDACL       uint32 = 0x00040000
	ADSRightWriteOwner      uint32 = 0x00080000
	ADSRightGenericRead     uint32 = 0x00000001
	ADSRightGenericWrite    uint32 = 0x00000002
	ADSRightGenericExecute  uint32 = 0x00000004
	ADSRightGenericAll      uint32 = 0x00000008
	ADSRightCreateChild     uint32 = 0x00000001
	ADSRightDeleteChild     uint32 = 0x00000002
	ADSRightListChildren    uint32 = 0x00000004
	ADSRightSelf            uint32 = 0x00000008
	ADSRightReadProp        uint32 = 0x00000010
	ADSRightWriteProp       uint32 = 0x00000020
	ADSRightDeleteTree      uint32 = 0x00000040
	ADSRightListObject      uint32 = 0x00000080
	ADSRightExtendedRight   uint32 = 0x00000100

	// Full control for AD objects
	FullControl uint32 = 0x000F01FF

	// Common combinations
	ReadProperty  uint32 = ADSRightReadProp
	WriteProperty uint32 = ADSRightWriteProp
	WriteAll      uint32 = WriteDACL | WriteOwner | ADSRightWriteProp | ADSRightWriteDACL
)

// ACE represents a single Access Control Entry.
type ACE struct {
	Type       ACEType
	Flags      ACEFlag
	AccessMask uint32
	ObjectGUID string // optional: for object ACEs (GUID string, may be empty)
	InheritGUID string // optional: for object ACEs
	SID        string // SID string like S-1-5-21-...
}

// DACL holds a Discretionary Access Control List.
type DACL struct {
	Revision byte
	ACEs     []ACE
}

// SecurityDescriptor represents a Windows security descriptor.
type SecurityDescriptor struct {
	Owner string // SID string
	Group string // SID string
	DACL  *DACL
	SACL  *DACL
}

// ParseSDDL parses an SDDL string into a SecurityDescriptor.
func ParseSDDL(sddl string) (*SecurityDescriptor, error) {
	return parseSddlString(sddl)
}

// BuildSDDL serializes a SecurityDescriptor back to an SDDL string.
func BuildSDDL(sd *SecurityDescriptor) string {
	return buildSddlString(sd)
}

// MarshalBinary serializes a SecurityDescriptor to a Windows binary security descriptor.
func MarshalBinary(sd *SecurityDescriptor) ([]byte, error) {
	return marshalSD(sd)
}

// UnmarshalBinary parses a Windows binary security descriptor.
func UnmarshalBinary(data []byte) (*SecurityDescriptor, error) {
	return unmarshalSD(data)
}

// --- Binary encoding ---

func marshalSD(sd *SecurityDescriptor) ([]byte, error) {
	// SECURITY_DESCRIPTOR_RELATIVE layout:
	// Revision(1) + Sbz1(1) + Control(2) + OffsetOwner(4) + OffsetGroup(4) + OffsetSacl(4) + OffsetDacl(4)
	var (
		ownerBytes []byte
		groupBytes []byte
		daclBytes  []byte
		err        error
	)

	if sd.Owner != "" {
		ownerBytes, err = encodeSID(sd.Owner)
		if err != nil {
			return nil, fmt.Errorf("encode owner SID: %w", err)
		}
	}
	if sd.Group != "" {
		groupBytes, err = encodeSID(sd.Group)
		if err != nil {
			return nil, fmt.Errorf("encode group SID: %w", err)
		}
	}
	if sd.DACL != nil {
		daclBytes, err = marshalACL(sd.DACL)
		if err != nil {
			return nil, fmt.Errorf("encode DACL: %w", err)
		}
	}

	const hdrSize = 20
	var control uint16 = 0x8000 // SE_SELF_RELATIVE
	if sd.DACL != nil {
		control |= 0x0004 // SE_DACL_PRESENT
	}

	offset := uint32(hdrSize)
	ownerOff := uint32(0)
	groupOff := uint32(0)
	saclOff := uint32(0)
	daclOff := uint32(0)

	if len(ownerBytes) > 0 {
		ownerOff = offset
		offset += uint32(len(ownerBytes))
	}
	if len(groupBytes) > 0 {
		groupOff = offset
		offset += uint32(len(groupBytes))
	}
	if len(daclBytes) > 0 {
		daclOff = offset
		offset += uint32(len(daclBytes))
	}

	hdr := make([]byte, hdrSize)
	hdr[0] = 1 // Revision
	binary.LittleEndian.PutUint16(hdr[2:4], control)
	binary.LittleEndian.PutUint32(hdr[4:8], ownerOff)
	binary.LittleEndian.PutUint32(hdr[8:12], groupOff)
	binary.LittleEndian.PutUint32(hdr[12:16], saclOff)
	binary.LittleEndian.PutUint32(hdr[16:20], daclOff)

	out := hdr
	out = append(out, ownerBytes...)
	out = append(out, groupBytes...)
	out = append(out, daclBytes...)
	return out, nil
}

func marshalACL(acl *DACL) ([]byte, error) {
	var acesBuf []byte
	for _, ace := range acl.ACEs {
		ab, err := marshalACE(ace)
		if err != nil {
			return nil, err
		}
		acesBuf = append(acesBuf, ab...)
	}

	// ACL header: AclRevision(1) + Sbz1(1) + AclSize(2) + AceCount(2) + Sbz2(2)
	aclSize := 8 + len(acesBuf)
	hdr := make([]byte, 8)
	hdr[0] = 2 // ACL revision
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(aclSize))
	binary.LittleEndian.PutUint16(hdr[4:6], uint16(len(acl.ACEs)))
	return append(hdr, acesBuf...), nil
}

func marshalACE(ace ACE) ([]byte, error) {
	sidBytes, err := encodeSID(ace.SID)
	if err != nil {
		return nil, fmt.Errorf("encode SID %q: %w", ace.SID, err)
	}

	if ace.ObjectGUID != "" {
		// ACCESS_ALLOWED_OBJECT_ACE or ACCESS_DENIED_OBJECT_ACE
		objGUID, err := parseGUID(ace.ObjectGUID)
		if err != nil {
			return nil, err
		}
		inhGUID := make([]byte, 16)
		objFlags := uint32(0x00000001) // ACE_OBJECT_TYPE_PRESENT
		if ace.InheritGUID != "" {
			inhBytes, err := parseGUID(ace.InheritGUID)
			if err != nil {
				return nil, err
			}
			copy(inhGUID, inhBytes)
			objFlags |= 0x00000002 // ACE_INHERITED_OBJECT_TYPE_PRESENT
		}

		// Header: type(1) + flags(1) + size(2)
		// Body: mask(4) + objFlags(4) + objGUID(16) + inhGUID(16) + SID(variable)
		size := 4 + 4 + 4 + 16 + 16 + len(sidBytes)
		body := make([]byte, 4, size)
		body[0] = byte(ace.Type)
		body[1] = byte(ace.Flags)
		binary.LittleEndian.PutUint16(body[2:4], uint16(size))
		body = appendU32LE(body, ace.AccessMask)
		body = appendU32LE(body, objFlags)
		body = append(body, objGUID...)
		body = append(body, inhGUID...)
		body = append(body, sidBytes...)
		return body, nil
	}

	// Simple ACE: type(1) + flags(1) + size(2) + mask(4) + SID(variable)
	size := 4 + 4 + len(sidBytes)
	body := make([]byte, 4, size)
	body[0] = byte(ace.Type)
	body[1] = byte(ace.Flags)
	binary.LittleEndian.PutUint16(body[2:4], uint16(size))
	body = appendU32LE(body, ace.AccessMask)
	body = append(body, sidBytes...)
	return body, nil
}

func unmarshalSD(data []byte) (*SecurityDescriptor, error) {
	if len(data) < 20 {
		return nil, fmt.Errorf("security descriptor too short")
	}
	sd := &SecurityDescriptor{}
	ownerOff := binary.LittleEndian.Uint32(data[4:8])
	groupOff := binary.LittleEndian.Uint32(data[8:12])
	daclOff := binary.LittleEndian.Uint32(data[16:20])

	if ownerOff > 0 && int(ownerOff) < len(data) {
		sid, err := decodeSID(data[ownerOff:])
		if err == nil {
			sd.Owner = sid
		}
	}
	if groupOff > 0 && int(groupOff) < len(data) {
		sid, err := decodeSID(data[groupOff:])
		if err == nil {
			sd.Group = sid
		}
	}
	if daclOff > 0 && int(daclOff) < len(data) {
		dacl, err := unmarshalACL(data[daclOff:])
		if err == nil {
			sd.DACL = dacl
		}
	}
	return sd, nil
}

func unmarshalACL(data []byte) (*DACL, error) {
	if len(data) < 8 {
		return nil, fmt.Errorf("ACL too short")
	}
	aceCount := int(binary.LittleEndian.Uint16(data[4:6]))
	acl := &DACL{Revision: data[0], ACEs: make([]ACE, 0, aceCount)}
	offset := 8
	for i := 0; i < aceCount; i++ {
		if offset+4 > len(data) {
			break
		}
		aceType := ACEType(data[offset])
		aceFlags := ACEFlag(data[offset+1])
		aceSize := int(binary.LittleEndian.Uint16(data[offset+2 : offset+4]))
		if offset+aceSize > len(data) {
			break
		}
		aceData := data[offset : offset+aceSize]

		ace := ACE{Type: aceType, Flags: aceFlags}
		if aceSize >= 8 {
			ace.AccessMask = binary.LittleEndian.Uint32(aceData[4:8])
		}
		if aceSize > 8 {
			sidStart := 8
			if aceType == ACETypeAllowObject || aceType == ACETypeDenyObject {
				// Object ACE: objFlags(4) + maybe objGUID(16) + maybe inhGUID(16)
				if aceSize >= 12 {
					objFlags := binary.LittleEndian.Uint32(aceData[8:12])
					sidStart = 12
					if objFlags&0x01 != 0 && aceSize >= sidStart+16 {
						ace.ObjectGUID = formatGUIDBytes(aceData[sidStart:])
						sidStart += 16
					}
					if objFlags&0x02 != 0 && aceSize >= sidStart+16 {
						ace.InheritGUID = formatGUIDBytes(aceData[sidStart:])
						sidStart += 16
					}
				}
			}
			if sid, err := decodeSID(aceData[sidStart:]); err == nil {
				ace.SID = sid
			}
		}
		acl.ACEs = append(acl.ACEs, ace)
		offset += aceSize
	}
	return acl, nil
}

func appendU32LE(b []byte, v uint32) []byte {
	return append(b, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
}
