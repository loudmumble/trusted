package acl

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// ADACLConfig holds LDAP credentials for AD ACL operations.
type ADACLConfig struct {
	DC       string
	Domain   string
	Username string
	Password string
	Hash     string
	UseTLS   bool
	Timeout  time.Duration
}

func (c *ADACLConfig) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return 10 * time.Second
}

func dialLDAP(cfg *ADACLConfig) (*ldap.Conn, error) {
	port := 389
	scheme := "ldap"
	if cfg.UseTLS {
		port = 636
		scheme = "ldaps"
	}
	addr := fmt.Sprintf("%s://%s:%d", scheme, cfg.DC, port)

	var l *ldap.Conn
	var err error
	if cfg.UseTLS {
		l, err = ldap.DialURL(addr, ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: true})) // #nosec G402 — pen-test tool targeting internal AD with self-signed certs
	} else {
		l, err = ldap.DialURL(addr)
	}
	if err != nil {
		return nil, fmt.Errorf("LDAP dial %s: %w", addr, err)
	}
	l.SetTimeout(cfg.timeout())

	bindUser := cfg.Username
	if !strings.Contains(bindUser, "@") && !strings.Contains(bindUser, "\\") {
		bindUser = cfg.Username + "@" + cfg.Domain
	}

	if err := l.Bind(bindUser, cfg.Password); err != nil {
		l.Close()
		return nil, fmt.Errorf("LDAP bind: %w", err)
	}
	return l, nil
}

// GetObjectSD retrieves the nTSecurityDescriptor for the given DN.
func GetObjectSD(cfg *ADACLConfig, dn string) (*SecurityDescriptor, error) {
	l, err := dialLDAP(cfg)
	if err != nil {
		return nil, err
	}
	defer l.Close()

	// Request OWNER|GROUP|DACL (flags = 7)
	sdFlags := ldap.NewControlMicrosoftSDFlags()
	sdFlags.ControlValue = 7

	req := ldap.NewSearchRequest(
		dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)",
		[]string{"nTSecurityDescriptor"},
		[]ldap.Control{sdFlags},
	)

	res, err := l.SearchWithPaging(req, 0)
	if err != nil {
		return nil, fmt.Errorf("LDAP search %s: %w", dn, err)
	}
	if len(res.Entries) == 0 {
		return nil, fmt.Errorf("object not found: %s", dn)
	}
	rawSD := res.Entries[0].GetRawAttributeValue("nTSecurityDescriptor")
	if rawSD == nil {
		return nil, fmt.Errorf("nTSecurityDescriptor not returned (check access)")
	}
	return UnmarshalBinary(rawSD)
}

// SetObjectSD replaces the nTSecurityDescriptor of the given DN with the provided
// security descriptor. The caller must have WriteDACL or WriteOwner right on the object.
func SetObjectSD(cfg *ADACLConfig, dn string, sd *SecurityDescriptor) error {
	l, err := dialLDAP(cfg)
	if err != nil {
		return err
	}
	defer l.Close()

	encoded, err := MarshalBinary(sd)
	if err != nil {
		return fmt.Errorf("marshal SD: %w", err)
	}

	mod := ldap.NewModifyRequest(dn, []ldap.Control{
		&ldap.ControlString{
			ControlType:  "1.2.840.113556.1.4.801",
			Criticality:  true,
			ControlValue: "\x30\x03\x02\x01\x04", // DACL only
		},
	})
	mod.Replace("nTSecurityDescriptor", []string{string(encoded)})
	return l.Modify(mod)
}

// SetSDDL parses an SDDL string and applies it to the given AD object.
func SetSDDL(cfg *ADACLConfig, dn, sddl string) error {
	sd, err := ParseSDDL(sddl)
	if err != nil {
		return fmt.Errorf("parse SDDL: %w", err)
	}
	return SetObjectSD(cfg, dn, sd)
}

// AddACE appends an ACE to the existing DACL of an AD object.
func AddACE(cfg *ADACLConfig, dn string, ace ACE) error {
	sd, err := GetObjectSD(cfg, dn)
	if err != nil {
		return fmt.Errorf("read current SD: %w", err)
	}
	if sd.DACL == nil {
		sd.DACL = &DACL{Revision: 4}
	}
	sd.DACL.ACEs = append(sd.DACL.ACEs, ace)
	return SetObjectSD(cfg, dn, sd)
}

// RemoveACEBySID removes all ACEs matching the given SID from the DACL of an AD object.
func RemoveACEBySID(cfg *ADACLConfig, dn, sid string) (int, error) {
	sd, err := GetObjectSD(cfg, dn)
	if err != nil {
		return 0, err
	}
	if sd.DACL == nil {
		return 0, nil
	}
	before := len(sd.DACL.ACEs)
	filtered := sd.DACL.ACEs[:0]
	for _, a := range sd.DACL.ACEs {
		if !strings.EqualFold(a.SID, sid) {
			filtered = append(filtered, a)
		}
	}
	sd.DACL.ACEs = filtered
	removed := before - len(sd.DACL.ACEs)
	if removed == 0 {
		return 0, nil
	}
	return removed, SetObjectSD(cfg, dn, sd)
}

// ApplyTemplate applies a named SDDL template (merged into existing DACL) to an AD object.
func ApplyTemplate(cfg *ADACLConfig, dn, templateName string, params map[string]string) error {
	sddl, err := BuildTemplate(templateName, params)
	if err != nil {
		return err
	}
	// Parse the template SDDL to get its ACEs
	templateSD, err := ParseSDDL(sddl)
	if err != nil {
		return fmt.Errorf("parse template SDDL: %w", err)
	}
	if templateSD.DACL == nil || len(templateSD.DACL.ACEs) == 0 {
		return fmt.Errorf("template produced no ACEs")
	}

	// Read current SD and append the template ACEs
	sd, err := GetObjectSD(cfg, dn)
	if err != nil {
		return fmt.Errorf("read current SD: %w", err)
	}
	if sd.DACL == nil {
		sd.DACL = &DACL{Revision: 4}
	}
	sd.DACL.ACEs = append(sd.DACL.ACEs, templateSD.DACL.ACEs...)
	return SetObjectSD(cfg, dn, sd)
}

// FindObjectDN resolves a sAMAccountName or UPN to a distinguished name.
func FindObjectDN(cfg *ADACLConfig, identity string) (string, error) {
	l, err := dialLDAP(cfg)
	if err != nil {
		return "", err
	}
	defer l.Close()

	baseDN := domainToDN(cfg.Domain)
	filter := fmt.Sprintf("(|(sAMAccountName=%s)(userPrincipalName=%s))",
		ldap.EscapeFilter(identity), ldap.EscapeFilter(identity))

	req := ldap.NewSearchRequest(baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		1, int(cfg.timeout().Seconds()), false, filter, []string{"dn"}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout())
	defer cancel()
	_ = ctx

	res, err := l.SearchWithPaging(req, 0)
	if err != nil {
		return "", fmt.Errorf("LDAP search: %w", err)
	}
	if len(res.Entries) == 0 {
		return "", fmt.Errorf("no object found for identity %q", identity)
	}
	return res.Entries[0].DN, nil
}

func domainToDN(domain string) string {
	parts := strings.Split(domain, ".")
	dcs := make([]string, len(parts))
	for i, p := range parts {
		dcs[i] = "DC=" + p
	}
	return strings.Join(dcs, ",")
}

// SDDLFromHex converts a hex-encoded nTSecurityDescriptor (from BloodHound/ldapsearch)
// to an SDDL string.
func SDDLFromHex(h string) (string, error) {
	data, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil {
		return "", fmt.Errorf("decode hex: %w", err)
	}
	sd, err := UnmarshalBinary(data)
	if err != nil {
		return "", err
	}
	return BuildSDDL(sd), nil
}

// ReplaceOwner changes the owner SID of an AD object's security descriptor.
func ReplaceOwner(cfg *ADACLConfig, dn, newOwnerSID string) error {
	sd, err := GetObjectSD(cfg, dn)
	if err != nil {
		return err
	}
	sd.Owner = newOwnerSID
	return SetObjectSD(cfg, dn, sd)
}

// DumpACL prints a human-readable ACL summary for an AD object.
func DumpACL(cfg *ADACLConfig, dn string) (string, error) {
	sd, err := GetObjectSD(cfg, dn)
	if err != nil {
		return "", err
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Object: %s\n", dn))
	sb.WriteString(fmt.Sprintf("Owner:  %s\n", sd.Owner))
	sb.WriteString(fmt.Sprintf("Group:  %s\n", sd.Group))
	if sd.DACL != nil {
		sb.WriteString(fmt.Sprintf("DACL (%d ACEs):\n", len(sd.DACL.ACEs)))
		for i, ace := range sd.DACL.ACEs {
			typeStr := "ALLOW"
			if ace.Type == ACETypeDeny || ace.Type == ACETypeDenyObject {
				typeStr = "DENY"
			}
			objGUID := ""
			if ace.ObjectGUID != "" {
				objGUID = " obj=" + ace.ObjectGUID
			}
			sb.WriteString(fmt.Sprintf("  [%d] %s sid=%s mask=0x%08X flags=0x%02X%s\n",
				i, typeStr, ace.SID, ace.AccessMask, byte(ace.Flags), objGUID))
		}
	}
	sb.WriteString("SDDL: ")
	sb.WriteString(BuildSDDL(sd))
	sb.WriteByte('\n')
	return sb.String(), nil
}
