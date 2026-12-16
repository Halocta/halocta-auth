package adminapi

import (
	"crypto/x509"
	"encoding/pem"
	"testing"
)

// TestIssueCertCAChain pins the internal PKI: a generated CA must sign a
// leaf whose SANs carry both DNS and IP entries, and the leaf must verify
// against the CA with the standard chain verifier.
func TestIssueCertCAChain(t *testing.T) {
	caDER, caKey, caCert, err := issueCert("Halocta Auth Root CA", 3650, true, nil, nil, nil)
	if err != nil {
		t.Fatalf("issue CA: %v", err)
	}
	if !caCert.IsCA {
		t.Fatal("CA certificate lacks IsCA")
	}
	if caCert.KeyUsage&x509.KeyUsageCertSign == 0 {
		t.Fatal("CA certificate lacks CertSign usage")
	}

	_, _, leaf, err := issueCert("radius.corp.local", 825, false,
		[]string{"radius.corp.local", "198.51.100.7"}, caCert, caKey)
	if err != nil {
		t.Fatalf("issue leaf: %v", err)
	}
	if leaf.Issuer.String() != caCert.Subject.String() {
		t.Fatalf("leaf issuer = %s, want CA subject %s", leaf.Issuer, caCert.Subject)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "radius.corp.local" {
		t.Fatalf("leaf SAN DNS = %v", leaf.DNSNames)
	}
	if len(leaf.IPAddresses) != 1 || leaf.IPAddresses[0].String() != "198.51.100.7" {
		t.Fatalf("leaf SAN IP = %v", leaf.IPAddresses)
	}

	// Standard chain verification: leaf under the CA roots.
	roots := x509.NewCertPool()
	cb, _ := pem.Decode([]byte(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))))
	_ = cb
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("chain verify: %v", err)
	}
}

// TestCAKeyEncryption round-trips the encrypted CA key store.
func TestCAKeyEncryption(t *testing.T) {
	key := "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----\n"
	enc, err := encryptKey("passphrase-1", key)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if enc == key {
		t.Fatal("ciphertext equals plaintext")
	}
	got, err := decryptKey("passphrase-1", enc)
	if err != nil || got != key {
		t.Fatalf("decrypt: %v %q", err, got)
	}
	if _, err := decryptKey("wrong", enc); err == nil {
		t.Fatal("wrong passphrase accepted")
	}
	// No passphrase stores in the clear and decrypts identically.
	plain, _ := encryptKey("", key)
	if plain != key {
		t.Fatal("empty passphrase should store in the clear")
	}
}
