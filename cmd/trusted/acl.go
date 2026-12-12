package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/loudmumble/trusted/pkg/acl"
	"github.com/spf13/cobra"
)

var aclCmd = &cobra.Command{
	Use:   "acl",
	Short: "AD ACL / SDDL editor — get, set, add-ace, remove-ace, templates, parse, build",
	Long: `Active Directory ACL and SDDL management.
Equivalent to SetACL.exe with integrated LDAP manipulation and a library of
known-working templates for common attack paths.

Subcommands:
  get         - Read and display the security descriptor (SDDL) of an AD object
  set         - Set the full security descriptor from an SDDL string
  add-ace     - Append an ACE (SDDL fragment) to the existing DACL
  remove-ace  - Remove all ACEs for a given SID from the DACL
  apply       - Apply a named template to an AD object
  templates   - List all available SDDL templates with descriptions
  parse       - Parse an SDDL string and display its structure
  build       - Build an SDDL string from a template (no LDAP required)
  from-hex    - Convert a hex-encoded nTSecurityDescriptor to SDDL

Examples:
  trusted acl get "CN=AdminUser,CN=Users,DC=corp,DC=local"
  trusted acl set "CN=AdminUser,..." "D:(A;;GA;;;S-1-5-21-1234567890-1234567890-1234567890-1111)"
  trusted acl add-ace "CN=Group Policy Creator Owners,..." "(A;;GA;;;S-1-5-21-...-500)"
  trusted acl remove-ace "CN=Target,..." S-1-5-21-...-1337
  trusted acl apply "CN=Target,..." ad:write-dacl-sid --param SID=S-1-5-21-...-1337
  trusted acl apply "CN=Target,..." ad:dcsync-sid --param SID=S-1-5-21-...-1337
  trusted acl templates
  trusted acl parse "D:(A;;GA;;;DA)(A;;WD;;;S-1-1-0)"
  trusted acl build ad:dcsync-sid --param SID=S-1-5-21-1234-5678-9012-1337
  trusted acl from-hex 01001480...`,
}

var aclGetCmd = &cobra.Command{
	Use:   "get <DN>",
	Short: "Read and display the security descriptor of an AD object",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := aclConfig(cmd)
		if err != nil {
			return err
		}
		output, err := acl.DumpACL(cfg, args[0])
		if err != nil {
			return err
		}
		fmt.Print(output)
		return nil
	},
}

var aclSetCmd = &cobra.Command{
	Use:   "set <DN> <SDDL>",
	Short: "Set the full security descriptor on an AD object from an SDDL string",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := aclConfig(cmd)
		if err != nil {
			return err
		}
		if err := acl.SetSDDL(cfg, args[0], args[1]); err != nil {
			return err
		}
		fmt.Printf("[+] Security descriptor set on %s\n", args[0])
		return nil
	},
}

var aclAddACECmd = &cobra.Command{
	Use:   "add-ace <DN> <ACE-SDDL>",
	Short: "Append an ACE to the DACL of an AD object (SDDL ACE fragment like '(A;;GA;;;DA)')",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := aclConfig(cmd)
		if err != nil {
			return err
		}
		// Parse the ACE from SDDL format: "(type;flags;rights;obj;inh;sid)"
		aceStr := strings.Trim(args[1], "()")
		sd, err := acl.ParseSDDL("D:(" + aceStr + ")")
		if err != nil || sd.DACL == nil || len(sd.DACL.ACEs) == 0 {
			return fmt.Errorf("invalid ACE SDDL: %q (expected format: (A;;GA;;;S-1-...))", args[1])
		}
		if err := acl.AddACE(cfg, args[0], sd.DACL.ACEs[0]); err != nil {
			return err
		}
		fmt.Printf("[+] ACE appended to DACL on %s\n", args[0])
		return nil
	},
}

var aclRemoveACECmd = &cobra.Command{
	Use:   "remove-ace <DN> <SID>",
	Short: "Remove all ACEs for a given SID from the DACL of an AD object",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := aclConfig(cmd)
		if err != nil {
			return err
		}
		removed, err := acl.RemoveACEBySID(cfg, args[0], args[1])
		if err != nil {
			return err
		}
		fmt.Printf("[+] Removed %d ACE(s) for SID %s from %s\n", removed, args[1], args[0])
		return nil
	},
}

var aclApplyCmd = &cobra.Command{
	Use:   "apply <DN> <template-name>",
	Short: "Apply a named SDDL template to an AD object (merged into existing DACL)",
	Args:  cobra.ExactArgs(2),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := aclConfig(cmd)
		if err != nil {
			return err
		}
		params, _ := cmd.Flags().GetStringArray("param")
		paramMap := parseParams(params)

		if err := acl.ApplyTemplate(cfg, args[0], args[1], paramMap); err != nil {
			return err
		}
		fmt.Printf("[+] Template %q applied to %s\n", args[1], args[0])
		return nil
	},
}

var aclTemplatesCmd = &cobra.Command{
	Use:   "templates",
	Short: "List all available SDDL templates",
	RunE: func(cmd *cobra.Command, args []string) error {
		templates := acl.ListTemplates()
		fmt.Printf("%-40s  %s\n", "Name", "Description")
		fmt.Println(strings.Repeat("-", 90))
		for _, t := range templates {
			params := ""
			if len(t.Params) > 0 {
				params = " [" + strings.Join(t.Params, ", ") + "]"
			}
			fmt.Printf("%-40s  %s%s\n", t.Name, t.Description, params)
		}
		return nil
	},
}

var aclParseCmd = &cobra.Command{
	Use:   "parse <SDDL>",
	Short: "Parse an SDDL string and display its structure",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		sd, err := acl.ParseSDDL(args[0])
		if err != nil {
			return fmt.Errorf("parse SDDL: %w", err)
		}
		fmt.Printf("Owner: %s\n", sd.Owner)
		fmt.Printf("Group: %s\n", sd.Group)
		if sd.DACL != nil {
			fmt.Printf("DACL (%d ACEs):\n", len(sd.DACL.ACEs))
			for i, ace := range sd.DACL.ACEs {
				typeStr := aceTypeStr(ace.Type)
				fmt.Printf("  [%d] type=%-12s sid=%-40s mask=0x%08X flags=0x%02X",
					i, typeStr, ace.SID, ace.AccessMask, byte(ace.Flags))
				if ace.ObjectGUID != "" {
					fmt.Printf(" obj=%s", ace.ObjectGUID)
				}
				fmt.Println()
			}
		}
		fmt.Printf("\nRebuilt SDDL: %s\n", acl.BuildSDDL(sd))
		return nil
	},
}

var aclBuildCmd = &cobra.Command{
	Use:   "build <template-name>",
	Short: "Build an SDDL string from a named template (no LDAP required)",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		params, _ := cmd.Flags().GetStringArray("param")
		paramMap := parseParams(params)
		sddl, err := acl.BuildTemplate(args[0], paramMap)
		if err != nil {
			return err
		}
		fmt.Println(sddl)
		return nil
	},
}

var aclFromHexCmd = &cobra.Command{
	Use:   "from-hex <hex>",
	Short: "Convert a hex-encoded nTSecurityDescriptor to an SDDL string",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		sddl, err := acl.SDDLFromHex(args[0])
		if err != nil {
			return err
		}
		fmt.Println(sddl)
		return nil
	},
}

func init() {
	rootCmd.AddCommand(aclCmd)

	// Register subcommands
	aclCmd.AddCommand(aclGetCmd, aclSetCmd, aclAddACECmd, aclRemoveACECmd,
		aclApplyCmd, aclTemplatesCmd, aclParseCmd, aclBuildCmd, aclFromHexCmd)

	// LDAP flags for subcommands that need a connection
	for _, sub := range []*cobra.Command{aclGetCmd, aclSetCmd, aclAddACECmd, aclRemoveACECmd, aclApplyCmd} {
		sub.Flags().String("dc", "", "Domain controller (overrides global --dc)")
		sub.Flags().Bool("ldaps", false, "Use LDAPS")
		sub.Flags().Int("timeout", 10, "Timeout in seconds")
	}

	// --param flag for template subcommands
	for _, sub := range []*cobra.Command{aclApplyCmd, aclBuildCmd} {
		sub.Flags().StringArray("param", nil, "Template parameter as Key=Value (may repeat)")
	}
}

func aclConfig(cmd *cobra.Command) (*acl.ADACLConfig, error) {
	dc, _ := cmd.Flags().GetString("dc")
	if dc == "" {
		dc, _ = rootCmd.PersistentFlags().GetString("dc")
	}
	domain, _ := rootCmd.PersistentFlags().GetString("domain")
	username, _ := rootCmd.PersistentFlags().GetString("username")
	password, _ := rootCmd.PersistentFlags().GetString("password")
	hash, _ := rootCmd.PersistentFlags().GetString("hash")
	useTLS, _ := cmd.Flags().GetBool("ldaps")
	if !useTLS {
		useTLS, _ = rootCmd.PersistentFlags().GetBool("ldaps")
	}
	timeout, _ := cmd.Flags().GetInt("timeout")

	if dc == "" {
		return nil, fmt.Errorf("--dc is required")
	}

	// hash→password conversion not implemented here; use password directly
	_ = hash

	return &acl.ADACLConfig{
		DC:       dc,
		Domain:   domain,
		Username: username,
		Password: password,
		UseTLS:   useTLS,
		Timeout:  time.Duration(timeout) * time.Second,
	}, nil
}

func parseParams(params []string) map[string]string {
	m := make(map[string]string, len(params))
	for _, p := range params {
		idx := strings.IndexByte(p, '=')
		if idx < 0 {
			m[p] = ""
		} else {
			m[p[:idx]] = p[idx+1:]
		}
	}
	return m
}

func aceTypeStr(t acl.ACEType) string {
	switch t {
	case acl.ACETypeAllow:
		return "ALLOW"
	case acl.ACETypeDeny:
		return "DENY"
	case acl.ACETypeAudit:
		return "AUDIT"
	case acl.ACETypeAllowObject:
		return "ALLOW_OBJECT"
	case acl.ACETypeDenyObject:
		return "DENY_OBJECT"
	default:
		return fmt.Sprintf("0x%02X", byte(t))
	}
}
