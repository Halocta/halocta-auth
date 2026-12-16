package model

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"strings"
	"time"
)

// RadiusMachineTrust binds a dedicated CA trust store to one AD directory.
// Only public CA certificates are distributed in the site snapshot.
type RadiusMachineTrust struct {
	Source string `json:"source"`
	CAPEM  string `json:"ca_pem"`
}

func (m RadiusMachineTrust) ID() string {
	hash := sha256.Sum256([]byte(m.Source + "\x00" + m.CAPEM))
	return hex.EncodeToString(hash[:])
}

func (m RadiusMachineTrust) Validate() error {
	if strings.TrimSpace(m.Source) == "" || len(m.CAPEM) > 64<<10 {
		return errors.New("choose an AD directory and its public CA chain")
	}
	rest := strings.TrimSpace(m.CAPEM)
	if rest == "" {
		return errors.New("supply the AD CS public CA chain in PEM format")
	}
	for rest != "" {
		if !strings.HasPrefix(rest, "-----BEGIN CERTIFICATE-----") {
			return errors.New("only public CA certificates may be imported")
		}
		const end = "-----END CERTIFICATE-----"
		block, tail, closed := strings.Cut(rest, end)
		if !closed || strings.Count(block, "-----BEGIN") != 1 {
			return errors.New("invalid CA certificate PEM")
		}
		b, next := pem.Decode([]byte(block + end))
		if b == nil || len(next) != 0 || b.Type != "CERTIFICATE" || len(b.Headers) > 0 {
			return errors.New("invalid CA certificate PEM")
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid || cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
			return errors.New("the machine trust chain needs valid CA certificates")
		}
		rest = strings.TrimSpace(tail)
	}
	return nil
}

func MachineDNS(name string) bool {
	if net.ParseIP(name) != nil || len(name) > 253 || !strings.Contains(name, ".") {
		return false
	}
	for _, part := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}
