package adminapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"halocta/internal/store"
)

func TestIntermediateMatchesPinnedRootAndOriginalCSR(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	cert := func(tpl, parent *x509.Certificate, key, signer *ecdsa.PrivateKey) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	now := time.Now().UTC().Truncate(time.Second)
	rootKey, interKey := newKey(), newKey()
	rootTpl := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Offline"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLen: 1}
	root := cert(&rootTpl, &rootTpl, rootKey, rootKey)
	subTpl := rootTpl
	subTpl.Subject = pkix.Name{CommonName: "Online"}
	subTpl.SerialNumber = big.NewInt(2)
	subTpl.NotAfter = now.Add(time.Hour)
	subTpl.MaxPathLenZero = true
	subTpl.MaxPathLen = 0
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subTpl.Subject}, interKey)
	if err != nil {
		t.Fatal(err)
	}
	req := store.IntermediateRequest{Root: asPEM("CERTIFICATE", root.Raw), CSR: asPEM("CERTIFICATE REQUEST", csr)}
	good := cert(&subTpl, root, interKey, rootKey)
	if _, err := validateIntermediate(req, good); err != nil {
		t.Fatal(err)
	}
	otherKey := newKey()
	otherRoot := cert(&rootTpl, &rootTpl, otherKey, otherKey)
	noLimit := subTpl
	noLimit.MaxPathLen = -1
	noLimit.MaxPathLenZero = false
	late := subTpl
	late.NotAfter = root.NotAfter.Add(time.Hour)
	for name, c := range map[string]*x509.Certificate{"same subject different root": cert(&subTpl, otherRoot, interKey, otherKey), "different key": cert(&subTpl, root, newKey(), rootKey), "unlimited CA": cert(&noLimit, root, interKey, rootKey), "outlives root": cert(&late, root, interKey, rootKey)} {
		t.Run(name, func(t *testing.T) {
			if _, err := validateIntermediate(req, c); err == nil {
				t.Fatal("unexpectedly accepted")
			}
		})
	}
	if _, err := publicCA(req.Root + asPEM("PRIVATE KEY", []byte("fixture"))); err == nil {
		t.Fatal("accepted bundled private key")
	}
}

func TestCurrentCADiagnostics(t *testing.T) {
	now := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	valid := x509.Certificate{Subject: pkix.Name{CommonName: "Lab Issuing CA"}, BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: now, NotAfter: now.Add(time.Hour)}
	if err := validateCurrentCA(&valid, now); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		want   string
		modify func(*x509.Certificate)
	}{
		{"缺少 CA 基本约束", func(c *x509.Certificate) { c.BasicConstraintsValid = false }},
		{"CA=FALSE", func(c *x509.Certificate) { c.IsCA = false }},
		{"Certificate Sign", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }},
		{"尚未生效", func(c *x509.Certificate) { c.NotBefore = now.Add(time.Minute) }},
		{"已过期", func(c *x509.Certificate) { c.NotAfter = now }},
	} {
		t.Run(tc.want, func(t *testing.T) {
			c := valid
			tc.modify(&c)
			err := validateCurrentCA(&c, now)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
}
