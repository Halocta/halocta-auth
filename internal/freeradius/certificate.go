package freeradius

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"time"
)

// CertificateConfig is the management node's policy for a site's EAP certificate.
type CertificateConfig struct {
	CAFingerprint string   `json:"ca_fingerprint"`
	DNSNames      []string `json:"dns_names"`
}

// CertificateBundle contains the public certificate pair returned to the node.
type CertificateBundle struct {
	ServerPEM string `json:"cert_pem"`
	CAPEM     string `json:"ca_pem"`
}

func ParseCertificate(data []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("expected a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func CertificateFingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func CertificateNeedsRenewal(cert *x509.Certificate, now time.Time) bool {
	window := min(30*24*time.Hour, cert.NotAfter.Sub(cert.NotBefore)/3)
	return !now.Before(cert.NotAfter.Add(-window))
}
