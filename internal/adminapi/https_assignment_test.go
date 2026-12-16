package adminapi

import (
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"halocta/internal/store"
)

func TestHTTPSAssignmentVerifiesIssuedMaterialAndEveryEndpoint(t *testing.T) {
	_, key, ca, err := issueCert("binding issuer", 30, true, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, leafKey, leaf, err := issueCert("portal.test", 5, false, []string{"portal.test", "192.0.2.15"}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	rec := store.HTTPSIssuedCertificate{Leaf: asPEM("CERTIFICATE", leaf.Raw), Chain: asPEM("CERTIFICATE", ca.Raw), IssuerDigest: fingerprint(ca.Raw), Fingerprint: fingerprint(leaf.Raw)}
	verify := func(rec store.HTTPSIssuedCertificate, names []string, now time.Time, want bool) {
		t.Helper()
		lists := newInventoryCRLs("")
		lists.now = now
		_, err := eligibleHTTPSCertificate(rec, names, lists)
		if (err == nil) != want {
			t.Fatalf("names=%v accepted=%t, err=%v", names, want, err)
		}
	}
	now := time.Now()
	names := []string{"portal.test", "192.0.2.15"}
	verify(rec, names, now, true)
	verify(rec, append(names, "uncovered.test"), now, false)
	verify(rec, nil, now, false)
	verify(rec, names, leaf.NotAfter, false)
	verify(rec, names, leaf.NotBefore.Add(-time.Second), false)
	wrong := rec
	wrong.IssuerDigest = "00"
	verify(wrong, names, now, false)
	wrong = rec
	wrong.Fingerprint = "00"
	verify(wrong, names, now, false)
	wrong = rec
	wrong.Leaf = rec.Chain
	wrong.Fingerprint = rec.IssuerDigest
	verify(wrong, names, now, false)
	client := *leaf
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	raw, err := x509.CreateCertificate(rand.Reader, &client, ca, &leafKey.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	wrong = rec
	wrong.Leaf = asPEM("CERTIFICATE", raw)
	wrong.Fingerprint = fingerprint(raw)
	verify(wrong, names, now, false)
}
