package apiclient

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// TLSOptions controls how the server certificate is verified.
//
// With no options the system trust store is used. CAFile replaces the system
// store with the given PEM bundle (for example /etc/pve/pve-root-ca.pem).
// Fingerprint pins the SHA-256 fingerprint of the server (leaf) certificate,
// as shown by Proxmox under "Certificates"; when both CAFile and Fingerprint
// are set, both must match. InsecureSkipVerify disables all verification and
// cannot be combined with the other two.
type TLSOptions struct {
	CAFile             string
	Fingerprint        string
	InsecureSkipVerify bool
}

func (t TLSOptions) config(host string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if t.InsecureSkipVerify {
		if t.CAFile != "" || t.Fingerprint != "" {
			return nil, errors.New("apiclient: insecure_skip_verify cannot be combined with ca_file or fingerprint")
		}
		cfg.InsecureSkipVerify = true
		return cfg, nil
	}

	var roots *x509.CertPool
	if t.CAFile != "" {
		pemData, err := os.ReadFile(t.CAFile)
		if err != nil {
			return nil, fmt.Errorf("apiclient: reading CA file: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("apiclient: no PEM certificates found in %s", t.CAFile)
		}
		cfg.RootCAs = roots
	}

	if t.Fingerprint == "" {
		return cfg, nil
	}
	want, err := ParseFingerprint(t.Fingerprint)
	if err != nil {
		return nil, err
	}
	// Chain verification is done by hand below so that a pinned self-signed
	// certificate (the Proxmox default) is accepted.
	cfg.InsecureSkipVerify = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("server presented no certificate")
		}
		leaf := cs.PeerCertificates[0]
		got := sha256.Sum256(leaf.Raw)
		if !bytes.Equal(got[:], want) {
			return fmt.Errorf("certificate fingerprint mismatch: server presented %s", FormatFingerprint(got[:]))
		}
		if roots == nil {
			return nil
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, err := leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: inter,
			DNSName:       host,
		})
		return err
	}
	return cfg, nil
}

// ParseFingerprint parses a SHA-256 fingerprint written as hex, with or
// without colons, spaces or a "sha256:" prefix, in any letter case.
func ParseFingerprint(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	if len(clean) >= 7 && strings.EqualFold(clean[:7], "sha256:") {
		clean = clean[7:]
	}
	clean = strings.NewReplacer(":", "", " ", "", "-", "").Replace(clean)
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != sha256.Size {
		return nil, fmt.Errorf("apiclient: fingerprint must be a SHA-256 hash (64 hex digits), got %q", s)
	}
	return b, nil
}

// FormatFingerprint renders b as upper-case hex pairs separated by colons,
// the format used by the Proxmox web interface.
func FormatFingerprint(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}
