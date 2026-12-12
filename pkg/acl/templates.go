package acl

import "fmt"

// Template names for well-known security configurations.
const (
	// AD object templates
	TplFullControlDA          = "ad:full-control-da"
	TplFullControlSID         = "ad:full-control-sid"
	TplWriteDACLSID           = "ad:write-dacl-sid"
	TplWriteOwnerSID          = "ad:write-owner-sid"
	TplWriteAllPropSID        = "ad:write-all-props-sid"
	TplReadAllPropSID         = "ad:read-all-props-sid"
	TplGenericAllSID          = "ad:generic-all-sid"
	TplExtendedRightsAll      = "ad:extended-rights-all-sid"
	TplDCSyncRights           = "ad:dcsync-sid"
	TplResetPasswordSID       = "ad:reset-password-sid"
	TplWriteAccountNameSID    = "ad:write-account-name-sid"
	TplWriteSPNSID            = "ad:write-spn-sid"
	TplWriteKeyCredentialLink = "ad:write-keycredential-link-sid"
	TplReadLAPS               = "ad:read-laps-sid"

	// GPO templates
	TplGPOFullControlSID  = "gpo:full-control-sid"
	TplGPOWritePropSID    = "gpo:write-prop-sid"
	TplGPOApplyGroupSID   = "gpo:apply-sid"

	// File/share templates
	TplFileFullControlSID = "file:full-control-sid"
	TplFileReadSID        = "file:read-sid"
	TplFileWriteSID       = "file:write-sid"
)

// GUIDs for specific AD extended rights and properties.
const (
	GUIDDSReplicationGetChanges        = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDDSReplicationGetChangesAll     = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDDSReplicationGetChangesInFilt  = "89e95b76-444d-4c62-991a-0facbeda640c"
	GUIDUserForceChangePassword        = "00299570-246d-11d0-a768-00aa006e0529"
	GUIDUserChangePassword             = "ab721a53-1e2f-11d0-9819-00aa0040529b"
	GUIDSAMAccountName                 = "3e0abfd0-126a-11d0-a060-00aa006c33ed"
	GUIDServicePrincipalName           = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	GUIDMSDSKeyCredentialLink          = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
	GUIDMSDSAllowedToActOnBehalfOf     = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
	GUIDMSDSGroupMSAMembership         = "88b3a12b-8cf1-478e-b7c0-86c85a3a2b97"
	GUIDConfidentialAttributeLAPS      = "880fd55e-43a9-43c8-b3d2-e5cedc5b69cd" // ms-Mcs-AdmPwd
	GUIDComputerManagedServiceAccount  = "ce206244-5827-4a86-ba1c-1c0c386c1b64"
)

// TemplateSpec describes a named SDDL template with parameter substitution.
type TemplateSpec struct {
	Name        string
	Description string
	// Params: keys that must be provided (e.g., "SID", "DOMAIN_SID")
	Params []string
	// Build returns the SDDL string with the given parameter values substituted.
	Build func(params map[string]string) (string, error)
}

// Templates is the full registry of named SDDL templates.
var Templates = map[string]*TemplateSpec{
	TplFullControlDA: {
		Name:        TplFullControlDA,
		Description: "Grant full control to Domain Admins (DA) on an AD object",
		Params:      nil,
		Build: func(p map[string]string) (string, error) {
			return "D:(A;;GA;;;DA)", nil
		},
	},

	TplFullControlSID: {
		Name:        TplFullControlSID,
		Description: "Grant full control (GenericAll) to the specified SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid, ok := p["SID"]
			if !ok || sid == "" {
				return "", fmt.Errorf("SID param required")
			}
			return fmt.Sprintf("D:(A;;GA;;;%s)", sid), nil
		},
	},

	TplWriteDACLSID: {
		Name:        TplWriteDACLSID,
		Description: "Grant WriteDACL + ReadControl to the specified SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid, ok := p["SID"]
			if !ok {
				return "", fmt.Errorf("SID required")
			}
			// WriteDACL | ReadControl | WriteOwner
			return fmt.Sprintf("D:(A;;WDRCWO;;;%s)", sid), nil
		},
	},

	TplWriteOwnerSID: {
		Name:        TplWriteOwnerSID,
		Description: "Grant WriteOwner to the specified SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;;WO;;;%s)", sid), nil
		},
	},

	TplWriteAllPropSID: {
		Name:        TplWriteAllPropSID,
		Description: "Grant WriteProperty (all properties) to the specified SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;;WP;;;%s)", sid), nil
		},
	},

	TplGenericAllSID: {
		Name:        TplGenericAllSID,
		Description: "Grant GenericAll (equivalent to FullControl) to the specified SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;OICI;GA;;;%s)", sid), nil
		},
	},

	TplDCSyncRights: {
		Name:        TplDCSyncRights,
		Description: "Grant DCSync rights (GetChanges + GetChangesAll + GetChangesInFilteredSet) to SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf(
				"D:(OA;;CR;%s;;%s)(OA;;CR;%s;;%s)(OA;;CR;%s;;%s)",
				GUIDDSReplicationGetChanges, sid,
				GUIDDSReplicationGetChangesAll, sid,
				GUIDDSReplicationGetChangesInFilt, sid,
			), nil
		},
	},

	TplResetPasswordSID: {
		Name:        TplResetPasswordSID,
		Description: "Grant User-Force-Change-Password extended right to SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(OA;;CR;%s;;%s)", GUIDUserForceChangePassword, sid), nil
		},
	},

	TplWriteSPNSID: {
		Name:        TplWriteSPNSID,
		Description: "Grant Write servicePrincipalName to SID (enables Kerberoasting setup)",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(OA;;WP;%s;;%s)", GUIDServicePrincipalName, sid), nil
		},
	},

	TplWriteKeyCredentialLink: {
		Name:        TplWriteKeyCredentialLink,
		Description: "Grant Write msDS-KeyCredentialLink to SID (enables Shadow Credentials)",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(OA;;WP;%s;;%s)", GUIDMSDSKeyCredentialLink, sid), nil
		},
	},

	TplReadLAPS: {
		Name:        TplReadLAPS,
		Description: "Grant read access to ms-Mcs-AdmPwd (LAPS) to SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(OA;;RP;%s;;%s)", GUIDConfidentialAttributeLAPS, sid), nil
		},
	},

	TplExtendedRightsAll: {
		Name:        TplExtendedRightsAll,
		Description: "Grant all extended rights (CR) to SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(OA;;CR;;;%s)", sid), nil
		},
	},

	TplGPOFullControlSID: {
		Name:        TplGPOFullControlSID,
		Description: "Grant full control on a GPO to SID (includes all GPO edit rights)",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;CIOI;GA;;;%s)", sid), nil
		},
	},

	TplGPOApplyGroupSID: {
		Name:        TplGPOApplyGroupSID,
		Description: "Grant Apply Group Policy (read+execute) to SID so the GPO applies to them",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			// Apply Group Policy: ReadProperty + ReadControl + GPRP (0x00000100) + Execute
			return fmt.Sprintf("D:(A;;0x00100031;;;%s)", sid), nil
		},
	},

	TplGPOWritePropSID: {
		Name:        TplGPOWritePropSID,
		Description: "Grant WriteProperty on a GPO object to SID (allows modifying GPO settings)",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;CIOI;WP;;;%s)", sid), nil
		},
	},

	TplReadAllPropSID: {
		Name:        TplReadAllPropSID,
		Description: "Grant ReadProperty (all properties) to the specified SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;;RP;;;%s)", sid), nil
		},
	},

	TplWriteAccountNameSID: {
		Name:        TplWriteAccountNameSID,
		Description: "Grant Write sAMAccountName to SID (allows renaming accounts)",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(OA;;WP;%s;;%s)", GUIDSAMAccountName, sid), nil
		},
	},

	TplFileFullControlSID: {
		Name:        TplFileFullControlSID,
		Description: "Grant full control on a file/directory to SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;OICI;FA;;;%s)", sid), nil
		},
	},

	TplFileReadSID: {
		Name:        TplFileReadSID,
		Description: "Grant read access on a file to SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;;FR;;;%s)", sid), nil
		},
	},

	TplFileWriteSID: {
		Name:        TplFileWriteSID,
		Description: "Grant write access on a file to SID",
		Params:      []string{"SID"},
		Build: func(p map[string]string) (string, error) {
			sid := p["SID"]
			if sid == "" {
				return "", fmt.Errorf("SID required")
			}
			return fmt.Sprintf("D:(A;;FW;;;%s)", sid), nil
		},
	},
}

// BuildTemplate returns the SDDL for the named template with given params.
func BuildTemplate(name string, params map[string]string) (string, error) {
	tpl, ok := Templates[name]
	if !ok {
		return "", fmt.Errorf("unknown template %q; run 'trusted acl templates' to list available templates", name)
	}
	return tpl.Build(params)
}

// ListTemplates returns all template names and descriptions.
func ListTemplates() []TemplateSpec {
	out := make([]TemplateSpec, 0, len(Templates))
	for _, t := range Templates {
		out = append(out, *t)
	}
	return out
}
