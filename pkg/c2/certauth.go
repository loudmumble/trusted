package c2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"strings"
	"time"
)

// CertAuthImplantConfig defines the configuration for a certificate-authenticated implant.
type CertAuthImplantConfig struct {
	ID         string    `json:"id"`
	C2URL      string    `json:"c2_url"`
	UPN        string    `json:"upn"`
	CertFile   string    `json:"cert_file"`
	KeyFile    string    `json:"key_file"`
	CACertFile string    `json:"ca_cert_file"` // CA cert for mTLS listener trust anchor
	Interval   int       `json:"interval_seconds"`
	Jitter     int       `json:"jitter_percent"`
	Created    time.Time `json:"created"`
	UseMTLS    bool      `json:"use_mtls"`
}

// GenerateCertAuthImplant creates a cert-auth implant configuration with forged certificates.
// The implant authenticates via Schannel mTLS on each check-in using a forged certificate.
func GenerateCertAuthImplant(c2URL, upn, outputDir string) (*CertAuthImplantConfig, error) {
	fmt.Printf("[+] Generating cert-auth implant for UPN: %s\n", upn)

	if err := os.MkdirAll(outputDir, 0700); err != nil {
		return nil, fmt.Errorf("create output dir: %w", err)
	}

	// Generate CA key pair and self-signed CA certificate (the mTLS trust anchor).
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	caSerial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	caTemplate := &x509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{
			CommonName:   "Trusted C2 CA",
			Organization: []string{"Trusted"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create CA certificate: %w", err)
	}
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}

	// Generate implant key pair
	implantKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate implant key: %w", err)
	}

	// Create implant certificate with UPN SAN, signed by the CA.
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	cn := upn
	if u, err := url.Parse("user://" + upn); err == nil {
		cn = u.User.Username()
	}

	implantTemplate := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Trusted"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		URIs: []*url.URL{
			{Scheme: "upn", Opaque: upn},
		},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, implantTemplate, caCert, &implantKey.PublicKey, caKey)
	if err != nil {
		return nil, fmt.Errorf("create implant certificate: %w", err)
	}

	// Use UPN username as base name for all output files.
	upnUser := upn
	if idx := strings.Index(upnUser, "@"); idx > 0 {
		upnUser = upnUser[:idx]
	}

	// Write CA certificate — this is the listener's mTLS trust anchor.
	caPath := outputDir + "/" + upnUser + "-ca.pem"
	if err := writePEM(caPath, "CERTIFICATE", caCertDER); err != nil {
		return nil, fmt.Errorf("write CA cert: %w", err)
	}

	// Write implant certificate and key.
	certPath := outputDir + "/" + upnUser + "-implant.pem"
	if err := writePEM(certPath, "CERTIFICATE", certDER); err != nil {
		return nil, fmt.Errorf("write implant cert: %w", err)
	}

	keyPath := outputDir + "/" + upnUser + "-implant-key.pem"
	keyDER, err := x509.MarshalECPrivateKey(implantKey)
	if err != nil {
		return nil, fmt.Errorf("marshal implant key: %w", err)
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", keyDER); err != nil {
		return nil, fmt.Errorf("write implant key: %w", err)
	}

	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("generate random ID: %w", err)
	}

	config := &CertAuthImplantConfig{
		ID:         hex.EncodeToString(b),
		C2URL:      c2URL,
		UPN:        upn,
		CertFile:   certPath,
		KeyFile:    keyPath,
		CACertFile: caPath,
		Interval:   5,
		Jitter:     20,
		Created:    time.Now(),
		UseMTLS:    true,
	}

	// Write config JSON
	configPath := outputDir + "/" + upnUser + "-implant.json"
	configData, _ := json.MarshalIndent(config, "", "  ")
	if err := os.WriteFile(configPath, configData, 0600); err != nil {
		return nil, fmt.Errorf("write config: %w", err)
	}

	fmt.Printf("[+] Cert-auth implant generated:\n")
	fmt.Printf("    ID: %s\n", config.ID)
	fmt.Printf("    UPN: %s\n", upn)
	fmt.Printf("    CA cert (listener trust anchor): %s\n", caPath)
	fmt.Printf("    Implant certificate: %s\n", certPath)
	fmt.Printf("    Implant key: %s\n", keyPath)
	fmt.Printf("    Config: %s\n", configPath)
	fmt.Printf("    mTLS: enabled — start listener with: trusted c2 start --ca-cert %s\n", caPath)

	return config, nil
}

// writePEM writes a single PEM block to path with mode 0600.
func writePEM(path, blockType string, der []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LoadCertAuthTLSConfig loads the mTLS config for a cert-auth implant.
func LoadCertAuthTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load keypair: %w", err)
	}

	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true, // #nosec G402 — C2 uses self-signed certs
	}, nil
}
