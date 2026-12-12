package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/loudmumble/trusted/internal/darkwarden"
	"github.com/loudmumble/trusted/internal/marshald"
)

var version = "1.0.0"

var (
	dwURL       string
	dwToken     string
	dwCA        string
	marshaldURL string
	dataDir     string
)

var rootCmd = &cobra.Command{
	Use:           "trusted",
	Aliases:       []string{"ted"},
	Short:         "Trusted — AD Trust Attack Framework",
	SilenceUsage:  true,
	SilenceErrors: true,
	Long: `Trusted is a pure Go Active Directory trust attack framework with integrated C2.
Abuses certificate trust, delegation trust, GPO trust, and authentication trust.

'Ted' can be used as an alias for 'trusted'.

Usage:
  trusted esc 1 -t Vuln -U admin@corp.local -d corp.local --dc dc01
  trusted enum -d corp.local --dc dc01
  trusted deleg enum -d corp.local --dc dc01
  trusted gpo enum -d corp.local --dc dc01
  trusted c2 start -b 0.0.0.0 -p 8443`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		ctx := context.Background()
		if dwURL != "" {
			svidDir := dataDir + "/svid"
			var svid *darkwarden.SVID
			var err error
			svid, err = darkwarden.Load(svidDir)
			if err != nil {
				if dwToken == "" {
					return nil
				}
				trustCA := []byte(dwCA)
				if len(trustCA) == 0 {
					caPath := dataDir + "/ca.pem"
					if trustCA, err = os.ReadFile(caPath); err != nil {
						return fmt.Errorf("darkwarden: no CA: %w", err)
					}
				}
				svid, err = darkwarden.Enroll(ctx, dwURL, dwToken, trustCA)
				if err != nil {
					return fmt.Errorf("darkwarden enroll: %w", err)
				}
				svid.Save(svidDir)
			}
			go func() {
				darkwarden.AutoRenew(ctx, dwURL, svidDir, svid, 30*1000000000, nil)
			}()
		}
		if marshaldURL != "" {
			client := marshald.NewClient(marshaldURL, dataDir, "")
			if client != nil {
				go client.Register()
			}
		}
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		fmt.Printf("Trusted v%s\n", version)
		return cmd.Help()
	},
}

func init() {
	// Root-level persistent flags — inherited by ALL commands
	rootCmd.PersistentFlags().StringP("dc", "D", "", "Target DC hostname")
	rootCmd.PersistentFlags().String("dc-ip", "", "KDC IP (if different from --dc)")
	rootCmd.PersistentFlags().StringP("domain", "d", "", "Active Directory domain")
	rootCmd.PersistentFlags().StringP("username", "u", "", "Domain username")
	rootCmd.PersistentFlags().StringP("password", "p", "", "Domain password")
	rootCmd.PersistentFlags().StringP("hash", "H", "", "NTLM hash (pass-the-hash)")
	rootCmd.PersistentFlags().BoolP("kerberos", "k", false, "Use Kerberos auth (GSSAPI/SPNEGO)")
	rootCmd.PersistentFlags().StringP("ccache", "C", "", "Kerberos ccache path")
	rootCmd.PersistentFlags().StringP("keytab", "K", "", "Kerberos keytab path")
	rootCmd.PersistentFlags().BoolP("ldaps", "L", false, "Use LDAPS (port 636)")
	rootCmd.PersistentFlags().BoolP("start-tls", "S", false, "Use StartTLS")
	rootCmd.PersistentFlags().BoolP("stealth", "s", false, "Stealth mode (jittered queries)")
	rootCmd.PersistentFlags().Int("timeout", 10, "Network timeout (seconds)")
	rootCmd.PersistentFlags().BoolP("json", "j", false, "JSON output")

	// Fleet conformance flags
	rootCmd.PersistentFlags().StringVar(&dwURL, "dw-url", "", "Darkwarden authority URL")
	rootCmd.PersistentFlags().StringVar(&dwToken, "dw-token", "", "Darkwarden join token")
	rootCmd.PersistentFlags().StringVar(&dwCA, "dw-ca", "", "Darkwarden CA PEM")
	rootCmd.PersistentFlags().StringVar(&marshaldURL, "marshald-url", "", "Marshald URL")
	rootCmd.PersistentFlags().StringVar(&dataDir, "data-dir", os.Getenv("TRUSTED_DATA_DIR"), "Data directory")
	if dataDir == "" {
		dataDir = "~/.trusted"
	}
	dataDir = expandHome(dataDir)
}

// expandHome resolves a leading "~" or "~/" to the user's home directory.
func expandHome(path string) string {
	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}
		return filepath.Join(home, strings.TrimPrefix(path, "~"))
	}
	return path
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
