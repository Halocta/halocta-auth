package model

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"
)

func TestRadiusMachineTrust(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	public := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	m := RadiusMachineTrust{Source: "staff", CAPEM: public}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	if m.ID() == (RadiusMachineTrust{Source: "other", CAPEM: public}).ID() {
		t.Fatal("directory change retained machine context")
	}
	for _, bad := range []string{"", public + "private material", "-----BEGIN CERTIFICATE-----\nmalformed\n" + public} {
		m.CAPEM = bad
		if m.Validate() == nil {
			t.Fatal("accepted malformed machine trust")
		}
	}
	for _, name := range []string{"*.corp.test", "10.0.0.1", "host/pc01.lab", "ldap)(", "PC01$"} {
		if MachineDNS(name) {
			t.Errorf("accepted invalid machine DNS %q", name)
		}
	}
}
