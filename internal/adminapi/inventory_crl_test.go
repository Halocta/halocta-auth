package adminapi

import (
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"halocta/internal/store"
)

func TestInventoryCRLEvidence(t *testing.T) {
	_, key, issuer, err := issueCert("QA issuer", 30, true, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, leafKey, leaf, err := issueCert("leaf.test", 7, false, []string{"leaf.test"}, issuer, key)
	if err != nil {
		t.Fatal(err)
	}
	_, otherKey, other, err := issueCert("QA issuer", 30, true, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: leaf.Subject}, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	profile := store.EnrollmentProfile{Identity: "web-dns", Functions: []string{"serverAuth"}, AllowedKeys: []string{"RSA 2048"}, Signature: "RSA-PSS / SHA-256", Days: 7}
	previous := store.EnrollmentRecord{
		Draft: json.RawMessage(`{"dns":["leaf.test"]}`), CSR: asPEM("CERTIFICATE REQUEST", csr),
		CertPEM: asPEM("CERTIFICATE", leaf.Raw), ChainPEM: asPEM("CERTIFICATE", issuer.Raw), IssuerDigest: fingerprint(issuer.Raw),
	}
	signingKey := asPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	renew := func(t *testing.T, dir string, allowed bool) {
		t.Helper()
		rec := previous
		err := (&Server{InventoryCRLDir: dir}).renewHTTPSCertificate(&rec, profile, previous.ChainPEM, signingKey)
		if (err == nil) != allowed || (rec.CertPEM != previous.CertPEM) != allowed {
			t.Fatalf("renewal allowed=%t, err=%v", allowed, err)
		}
	}
	t.Run("no CRL policy configured", func(t *testing.T) { renew(t, "", true) })
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	revoked := now.Add(-2 * time.Hour)
	for _, tc := range []struct {
		name                    string
		change                  func(*x509.RevocationList)
		wantState, wantEvidence string
	}{
		{"no file", nil, "unknown", "unavailable"},
		{"current matching entry", nil, "revoked", "verified"},
		{"current absent entry", func(l *x509.RevocationList) { l.RevokedCertificateEntries = nil }, "unlisted", "verified"},
		{"expired list", func(l *x509.RevocationList) { l.NextUpdate = now }, "unknown", "stale"},
		{"future list", func(l *x509.RevocationList) { l.ThisUpdate = now.Add(time.Minute) }, "unknown", "stale"},
		{"other signer", nil, "unknown", "invalid"},
		{"delta list", func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 27}, Critical: true, Value: []byte{2, 1, 1}}}
		}, "unknown", "unsupported"},
		{"scoped list", func(l *x509.RevocationList) {
			l.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{48, 0}}}
		}, "unknown", "unsupported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lists := newInventoryCRLs(dir)
			lists.now = now
			list := &x509.RevocationList{Number: big.NewInt(10), ThisUpdate: now.Add(-time.Hour), NextUpdate: now.Add(time.Hour), RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: leaf.SerialNumber, RevocationTime: revoked, ReasonCode: 1}}}
			if tc.change != nil {
				tc.change(list)
			}
			signerKey, signer := key, issuer
			if tc.name == "other signer" {
				signerKey, signer = otherKey, other
			}
			if tc.name != "no file" {
				der, err := x509.CreateRevocationList(rand.Reader, list, signer, signerKey)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, fingerprint(issuer.Raw)+".crl"), der, 0600); err != nil {
					t.Fatal(err)
				}
			}
			renew(t, dir, tc.wantState == "unlisted")
			candidate := store.HTTPSIssuedCertificate{Leaf: previous.CertPEM, Chain: previous.ChainPEM, IssuerDigest: previous.IssuerDigest, Fingerprint: fingerprint(leaf.Raw)}
			_, bindingErr := eligibleHTTPSCertificate(candidate, []string{"leaf.test"}, lists)
			if (bindingErr == nil) != (tc.wantState == "unlisted") {
				t.Fatalf("HTTPS binding revocation policy: %v", bindingErr)
			}
			got := lists.lookup(leaf, []*x509.Certificate{issuer})
			if got.State != tc.wantState || got.Evidence != tc.wantEvidence {
				t.Fatalf("got %+v", got)
			}
			if (got.CheckedAt != nil) != (tc.wantEvidence == "verified") {
				t.Fatal("unexpected verification time", got)
			}
			if tc.wantState == "revoked" && (got.Reason != "keyCompromise" || got.RevokedAt == nil || !got.RevokedAt.Equal(revoked)) {
				t.Fatal(got)
			}
			rows := []store.EnrollmentRecord{{Certificate: json.RawMessage(`{"name":"leaf.test"}`), CertPEM: asPEM("CERTIFICATE", leaf.Raw), ChainPEM: asPEM("CERTIFICATE", issuer.Raw), IssuerDigest: fingerprint(issuer.Raw)}}
			if err = lists.annotateRequests(rows, nil); err != nil {
				t.Fatal(err)
			}
			var row struct {
				Name       string
				Revocation inventoryRevocation
			}
			if err = json.Unmarshal(rows[0].Certificate, &row); err != nil || row.Name != "leaf.test" || row.Revocation.State != tc.wantState {
				t.Fatalf("%+v %v", row, err)
			}
		})
	}
}
