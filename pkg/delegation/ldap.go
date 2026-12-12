package delegation

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
	"github.com/loudmumble/trusted/pkg/pki"
	"github.com/loudmumble/trusted/pkg/util"
)

func ConnectLDAP(ctx context.Context, cfg *pki.ADCSConfig) (*ldap.Conn, error) {
	return pki.ConnectLDAP(ctx, cfg)
}

func EnumerateDelegation(ctx context.Context, cfg *pki.ADCSConfig, conn *ldap.Conn) (*DelegationEnumResult, error) {
	result := &DelegationEnumResult{}

	targets, err := enumerateUsersWithDelegation(ctx, cfg, conn)
	if err != nil {
		return nil, fmt.Errorf("enumerate users: %w", err)
	}
	result.Targets = append(result.Targets, targets...)

	compTargets, err := enumerateComputersWithDelegation(ctx, cfg, conn)
	if err != nil {
		return nil, fmt.Errorf("enumerate computers: %w", err)
	}
	result.Targets = append(result.Targets, compTargets...)

	rbcdTargets, err := enumerateRBCDTargets(ctx, cfg, conn)
	if err != nil {
		return nil, fmt.Errorf("enumerate RBCD targets: %w", err)
	}
	result.Targets = append(result.Targets, rbcdTargets...)

	for _, t := range result.Targets {
		switch t.Type {
		case DelegationUnconstrained:
			result.UnconstrainedCount++
		case DelegationConstrained, DelegationConstrainedRCB:
			result.ConstrainedCount++
		case DelegationResourceBased:
			result.RBCDCount++
		}
	}

	writable, err := enumerateWritableForRBCD(ctx, cfg, conn)
	if err == nil {
		result.WritableForRBCD = writable
	}

	return result, nil
}

func enumerateUsersWithDelegation(ctx context.Context, cfg *pki.ADCSConfig, conn *ldap.Conn) ([]DelegationTarget, error) {
	baseDN := buildDomainDN(cfg.Domain)
	// Match unconstrained (0x80000) OR constrained-with-protocol-transition (0x1000000)
	filter := "(&(objectClass=user)(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216)))"
	attrs := []string{
		"sAMAccountName", "distinguishedName", "userAccountControl",
		"servicePrincipalName", "msDS-AllowedToDelegateTo",
		"msDS-AllowedToActOnBehalfOfOtherIdentity",
	}

	searchReq := ldap.NewSearchRequest(
		baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter, attrs, nil,
	)

	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP search: %w", err)
	}

	var targets []DelegationTarget
	for _, entry := range result.Entries {
		target := DelegationTarget{
			Name:       entry.GetAttributeValue("sAMAccountName"),
			DN:         entry.GetAttributeValue("distinguishedName"),
			IsComputer: false,
		}

		if v := entry.GetAttributeValue("userAccountControl"); v != "" {
			if uac, err := strconv.ParseUint(v, 10, 32); err == nil {
				target.UserAccountControl = uint32(uac)
			}
		}

		target.AllowedSPNs = entry.GetAttributeValues("servicePrincipalName")
		target.DelegatedTo = entry.GetAttributeValues("msDS-AllowedToDelegateTo")

		if rawSD := entry.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity"); len(rawSD) > 0 {
			target.MSDSAllowedToAct = fmt.Sprintf("<binary security descriptor: %d bytes>", len(rawSD))
			target.RBCDSIDs = parseMSDSSIDsFromSD(rawSD)
		}

		if target.UserAccountControl&flagTrustedForDelegation != 0 {
			target.Type = DelegationUnconstrained
			target.HasDelegation = true
		} else if target.UserAccountControl&flagTrustedToAuthForDelegation != 0 {
			if len(target.DelegatedTo) > 0 {
				target.Type = DelegationConstrained
			} else {
				target.Type = DelegationConstrainedRCB
			}
			target.HasDelegation = true
		}

		if target.HasDelegation {
			targets = append(targets, target)
		}
	}

	return targets, nil
}

func enumerateComputersWithDelegation(ctx context.Context, cfg *pki.ADCSConfig, conn *ldap.Conn) ([]DelegationTarget, error) {
	baseDN := buildDomainDN(cfg.Domain)
	// Match unconstrained (0x80000=524288) OR constrained-with-protocol-transition (0x1000000=16777216)
	filter := "(&(objectClass=computer)(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216)))"
	attrs := []string{
		"sAMAccountName", "distinguishedName", "userAccountControl",
		"servicePrincipalName", "msDS-AllowedToDelegateTo",
		"msDS-AllowedToActOnBehalfOfOtherIdentity",
	}

	searchReq := ldap.NewSearchRequest(
		baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter, attrs, nil,
	)

	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP search: %w", err)
	}

	var targets []DelegationTarget
	for _, entry := range result.Entries {
		target := DelegationTarget{
			Name:       entry.GetAttributeValue("sAMAccountName"),
			DN:         entry.GetAttributeValue("distinguishedName"),
			IsComputer: true,
		}

		if v := entry.GetAttributeValue("userAccountControl"); v != "" {
			if uac, err := strconv.ParseUint(v, 10, 32); err == nil {
				target.UserAccountControl = uint32(uac)
			}
		}

		target.AllowedSPNs = entry.GetAttributeValues("servicePrincipalName")
		target.DelegatedTo = entry.GetAttributeValues("msDS-AllowedToDelegateTo")

		if rawSD := entry.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity"); len(rawSD) > 0 {
			target.MSDSAllowedToAct = fmt.Sprintf("<binary security descriptor: %d bytes>", len(rawSD))
			target.RBCDSIDs = parseMSDSSIDsFromSD(rawSD)
		}

		if target.UserAccountControl&flagTrustedForDelegation != 0 {
			target.Type = DelegationUnconstrained
			target.HasDelegation = true
		} else if target.UserAccountControl&flagTrustedToAuthForDelegation != 0 {
			if len(target.DelegatedTo) > 0 {
				target.Type = DelegationConstrained
			} else {
				target.Type = DelegationConstrainedRCB
			}
			target.HasDelegation = true
		}

		if len(target.RBCDSIDs) > 0 && target.Type != DelegationResourceBased {
			target.Type = DelegationResourceBased
			target.HasDelegation = true
		}

		if target.HasDelegation {
			targets = append(targets, target)
		}
	}

	return targets, nil
}

func enumerateRBCDTargets(ctx context.Context, cfg *pki.ADCSConfig, conn *ldap.Conn) ([]DelegationTarget, error) {
	baseDN := buildDomainDN(cfg.Domain)
	filter := "(&(objectClass=computer)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))"
	attrs := []string{
		"sAMAccountName", "distinguishedName",
		"msDS-AllowedToActOnBehalfOfOtherIdentity",
	}

	searchReq := ldap.NewSearchRequest(
		baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter, attrs, nil,
	)

	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP search: %w", err)
	}

	var targets []DelegationTarget
	for _, entry := range result.Entries {
		rawSD := entry.GetRawAttributeValue("msDS-AllowedToActOnBehalfOfOtherIdentity")
		if len(rawSD) == 0 {
			continue
		}

		target := DelegationTarget{
			Name:             entry.GetAttributeValue("sAMAccountName"),
			DN:               entry.GetAttributeValue("distinguishedName"),
			IsComputer:       true,
			Type:             DelegationResourceBased,
			MSDSAllowedToAct: fmt.Sprintf("<binary security descriptor: %d bytes>", len(rawSD)),
			RBCDSIDs:         parseMSDSSIDsFromSD(rawSD),
			HasDelegation:    true,
		}
		targets = append(targets, target)
	}

	return targets, nil
}

func enumerateWritableForRBCD(ctx context.Context, cfg *pki.ADCSConfig, conn *ldap.Conn) ([]string, error) {
	baseDN := buildDomainDN(cfg.Domain)

	// Resolve operator SID so we can filter ACEs to only those that grant the
	// operator write access, not any arbitrary trustee.
	operatorSID, _ := GetObjectSID(conn, baseDN, cfg.Username)

	filter := "(objectClass=computer)"
	attrs := []string{"sAMAccountName", "nTSecurityDescriptor"}

	searchReq := ldap.NewSearchRequest(
		baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		0, 0, false, filter, attrs, nil,
	)

	result, err := conn.Search(searchReq)
	if err != nil {
		return nil, fmt.Errorf("LDAP search: %w", err)
	}

	var writable []string
	for _, entry := range result.Entries {
		sd := entry.GetRawAttributeValue("nTSecurityDescriptor")
		if len(sd) == 0 {
			continue
		}
		if isWritableForRBCD(sd, operatorSID) {
			writable = append(writable, entry.GetAttributeValue("sAMAccountName"))
		}
	}

	return writable, nil
}

func isWritableForRBCD(sd []byte, operatorSID string) bool {
	if len(sd) == 0 {
		return false
	}

	sdParsed, err := pki.ParseSecurityDescriptor(sd)
	if err != nil || sdParsed == nil || sdParsed.DACL == nil {
		return false
	}

	for _, ace := range sdParsed.DACL.ACEs {
		if ace.Type != 0x00 { // ACCESS_ALLOWED only
			continue
		}
		// If the operator's SID is known, only report ACEs that apply to the operator
		if operatorSID != "" && ace.SIDText != operatorSID {
			continue
		}
		if ace.Mask&0x10000000 != 0 || // GenericAll
			ace.Mask&0x40000000 != 0 || // GenericWrite
			ace.Mask&0x00040000 != 0 || // WriteDACL
			ace.Mask&0x00080000 != 0 { // WriteOwner
			return true
		}
	}

	return false
}

// parseMSDSSIDsFromSD parses a binary Windows SECURITY_DESCRIPTOR stored in
// msDS-AllowedToActOnBehalfOfOtherIdentity and returns the SIDs from its DACL.
func parseMSDSSIDsFromSD(rawSD []byte) []SIDEntry {
	sd, err := pki.ParseSecurityDescriptor(rawSD)
	if err != nil || sd == nil || sd.DACL == nil {
		return nil
	}
	var entries []SIDEntry
	for _, ace := range sd.DACL.ACEs {
		if ace.SIDText == "" {
			continue
		}
		entries = append(entries, SIDEntry{
			SID:        ace.SIDText,
			AccessMask: ace.Mask,
			ObjectSID:  ace.SID,
		})
	}
	return entries
}

func buildDomainDN(domain string) string {
	return util.BuildDomainDN(domain)
}

func SetConstrainedDelegation(conn *ldap.Conn, targetDN, spn string) error {
	modReq := ldap.NewModifyRequest(targetDN, nil)
	modReq.Add("msDS-AllowedToDelegateTo", []string{spn})
	return conn.Modify(modReq)
}

func RemoveConstrainedDelegation(conn *ldap.Conn, targetDN, spn string) error {
	modReq := ldap.NewModifyRequest(targetDN, nil)
	modReq.Delete("msDS-AllowedToDelegateTo", []string{spn})
	return conn.Modify(modReq)
}

func SetRBCD(conn *ldap.Conn, targetDN, allowedSID string) error {
	sidBytes, err := parseSIDToBinary(allowedSID)
	if err != nil {
		return fmt.Errorf("parse SID %q: %w", allowedSID, err)
	}
	sd := buildAllowACEDescriptor(sidBytes)
	modReq := ldap.NewModifyRequest(targetDN, nil)
	modReq.Replace("msDS-AllowedToActOnBehalfOfOtherIdentity", []string{string(sd)})
	return conn.Modify(modReq)
}

// parseSIDToBinary converts a SID string (S-1-5-21-...) to its binary representation.
func parseSIDToBinary(sidStr string) ([]byte, error) {
	parts := strings.Split(sidStr, "-")
	if len(parts) < 3 || parts[0] != "S" {
		return nil, fmt.Errorf("invalid SID: %s", sidStr)
	}
	authority, err := strconv.ParseUint(parts[2], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("parse authority: %w", err)
	}
	subAuths := parts[3:]
	sid := make([]byte, 8+len(subAuths)*4)
	sid[0] = 1
	sid[1] = byte(len(subAuths))
	sid[2] = byte(authority >> 40)
	sid[3] = byte(authority >> 32)
	sid[4] = byte(authority >> 24)
	sid[5] = byte(authority >> 16)
	sid[6] = byte(authority >> 8)
	sid[7] = byte(authority)
	for i, sub := range subAuths {
		v, err := strconv.ParseUint(sub, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("parse sub-authority %d: %w", i, err)
		}
		binary.LittleEndian.PutUint32(sid[8+i*4:], uint32(v))
	}
	return sid, nil
}

// buildAllowACEDescriptor creates a self-relative SECURITY_DESCRIPTOR with a DACL
// containing a single ACCESS_ALLOWED_ACE granting the given SID full control.
func buildAllowACEDescriptor(sidBytes []byte) []byte {
	const accessMask = uint32(0x001F01FF) // GenericAll
	aceSize := uint16(8 + len(sidBytes))
	ace := make([]byte, aceSize)
	// ace[0]=ACCESS_ALLOWED, ace[1]=flags=0
	binary.LittleEndian.PutUint16(ace[2:4], aceSize)
	binary.LittleEndian.PutUint32(ace[4:8], accessMask)
	copy(ace[8:], sidBytes)

	aclSize := uint16(8 + len(ace))
	acl := make([]byte, 8)
	acl[0] = 0x02 // AclRevision
	binary.LittleEndian.PutUint16(acl[2:4], aclSize)
	binary.LittleEndian.PutUint16(acl[4:6], 1) // AceCount
	acl = append(acl, ace...)

	sd := make([]byte, 20)
	sd[0] = 0x01                                    // Revision
	binary.LittleEndian.PutUint16(sd[2:4], 0x8004) // SE_DACL_PRESENT | SE_SELF_RELATIVE
	binary.LittleEndian.PutUint32(sd[16:20], 20)   // OffsetDacl
	return append(sd, acl...)
}

func RemoveRBCD(conn *ldap.Conn, targetDN string) error {
	modReq := ldap.NewModifyRequest(targetDN, nil)
	modReq.Replace("msDS-AllowedToActOnBehalfOfOtherIdentity", []string{})
	return conn.Modify(modReq)
}

func CreateMachineAccount(conn *ldap.Conn, domain, name, password string) (string, error) {
	dn := fmt.Sprintf("CN=%s,CN=Computers,%s", name, buildDomainDN(domain))

	// WORKSTATION_TRUST_ACCOUNT (0x1000) | DONT_EXPIRE_PASSWORD (0x10000)
	uc := uint32(0x1000 | 0x10000)

	addReq := ldap.NewAddRequest(dn, nil)
	addReq.Attribute("objectClass", []string{"computer"})
	addReq.Attribute("sAMAccountName", []string{name + "$"})
	addReq.Attribute("userAccountControl", []string{fmt.Sprintf("%d", uc)})
	addReq.Attribute("unicodePwd", []string{encodeUnicodePwd(password)})

	if err := conn.Add(addReq); err != nil {
		return "", fmt.Errorf("create machine account: %w", err)
	}

	return dn, nil
}

// encodeUnicodePwd encodes a password for the unicodePwd LDAP attribute.
// AD requires the password wrapped in double-quotes and encoded as UTF-16LE.
func encodeUnicodePwd(password string) string {
	quoted := `"` + password + `"`
	enc := utf16.Encode([]rune(quoted))
	b := make([]byte, len(enc)*2)
	for i, v := range enc {
		binary.LittleEndian.PutUint16(b[i*2:], v)
	}
	return string(b)
}

// GetObjectSID looks up an object's SID string by sAMAccountName.
func GetObjectSID(conn *ldap.Conn, baseDN, samAccountName string) (string, error) {
	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(samAccountName)),
		[]string{"objectSid"},
		nil,
	)
	res, err := conn.Search(searchReq)
	if err != nil {
		return "", fmt.Errorf("search SID for %s: %w", samAccountName, err)
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("object not found: %s", samAccountName)
	}
	rawSID := res.Entries[0].GetRawAttributeValue("objectSid")
	if len(rawSID) == 0 {
		return "", fmt.Errorf("no objectSid for %s", samAccountName)
	}
	return formatSID(rawSID), nil
}

// formatSID converts a binary SID to S-1-N-... string format.
func formatSID(b []byte) string {
	if len(b) < 8 {
		return ""
	}
	subAuthCount := int(b[1])
	if len(b) < 8+subAuthCount*4 {
		return ""
	}
	authority := uint64(b[2])<<40 | uint64(b[3])<<32 | uint64(b[4])<<24 |
		uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
	sid := fmt.Sprintf("S-1-%d", authority)
	for i := 0; i < subAuthCount; i++ {
		sub := binary.LittleEndian.Uint32(b[8+i*4:])
		sid += fmt.Sprintf("-%d", sub)
	}
	return sid
}

func FindComputerDN(conn *ldap.Conn, baseDN, samAccountName string) (string, error) {
	searchReq := ldap.NewSearchRequest(
		baseDN,
		ldap.ScopeWholeSubtree,
		ldap.NeverDerefAliases,
		0, 0, false,
		fmt.Sprintf("(&(objectClass=computer)(sAMAccountName=%s))", ldap.EscapeFilter(samAccountName)),
		[]string{"distinguishedName"},
		nil,
	)
	res, err := conn.Search(searchReq)
	if err != nil {
		return "", fmt.Errorf("search computer: %w", err)
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("computer not found: %s", samAccountName)
	}
	return res.Entries[0].DN, nil
}

func DeleteMachineAccount(conn *ldap.Conn, dn string) error {
	delReq := ldap.NewDelRequest(dn, nil)
	return conn.Del(delReq)
}

func SetMachinePassword(conn *ldap.Conn, dn, password string) error {
	modReq := ldap.NewModifyRequest(dn, nil)
	modReq.Replace("unicodePwd", []string{encodeUnicodePwd(password)})
	return conn.Modify(modReq)
}
