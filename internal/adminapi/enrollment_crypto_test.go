package adminapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	"halocta/internal/store"
)

func TestEnrollmentIssuesOnlyTemplateUsagesAndNames(t *testing.T) {
	_, key, ca, err := issueCert("Issuing CA", 2, true, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := store.EnrollmentProfile{Identity: "web-dns", DNS: []string{"login.example.org"}, AllowedKeys: []string{"ECDSA P-256"}, Functions: []string{"serverAuth"}, Signature: "RSA-PSS / SHA-256", Days: 90}
	n, err := buildNames(p, enrollmentInput{DNS: p.DNS})
	if err != nil {
		t.Fatal(err)
	}
	subjectKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	makeCSR := func(dns string) string {
		t.Helper()
		b, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: p.DNS[0]}, DNSNames: []string{dns}}, subjectKey)
		if e != nil {
			t.Fatal(e)
		}
		return asPEM("CERTIFICATE REQUEST", b)
	}
	if _, err := parseEnrollmentCSR(makeCSR("other.example.org"), p, n); err == nil {
		t.Fatal("accepted a DNS name outside the template")
	}
	csr, err := parseEnrollmentCSR(makeCSR(p.DNS[0]), p, n)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := issueEnrollment(p, n, csr, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.IsCA || !leaf.NotAfter.Equal(ca.NotAfter) || leaf.SignatureAlgorithm != x509.SHA256WithRSAPSS || !subjectKey.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("leaf does not match the approved term, signature or key")
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	opts := x509.VerifyOptions{Roots: roots, DNSName: p.DNS[0], CurrentTime: time.Now(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatal(err)
	}
	opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if _, err := leaf.Verify(opts); err == nil {
		t.Fatal("leaf also authorized for client authentication")
	}
}

func TestEnrollmentPrimaryNameAmongSelectedAddresses(t *testing.T) {
	p := store.EnrollmentProfile{
		Identity: "web-dns-ip", DNS: []string{"login.example.org", "portal.example.org"}, IPs: []string{"192.0.2.10"},
		Organization: "Example", OrgUnit: "IT",
	}
	in := enrollmentInput{DNS: p.DNS, IPs: p.IPs}
	for _, primary := range []string{"", p.DNS[1], p.IPs[0]} {
		in.CommonName = primary
		names, err := buildNames(p, in)
		if err != nil {
			t.Fatal(err)
		}
		want := primary
		if want == "" {
			want = p.DNS[0] // Requests saved before explicit CN selection.
		}
		if got := names.distinguishedName(p).String(); got != "CN="+want+",OU=IT,O=Example" {
			t.Errorf("unexpected subject %s", got)
		}
		if len(names.labels) != 3 {
			t.Errorf("selected SANs lost: %v", names.labels)
		}
	}
	in.CommonName = p.DNS[1]
	in.DNS = p.DNS[:1]
	if _, err := buildNames(p, in); err == nil {
		t.Fatal("accepted an unselected primary name")
	}
}

func TestRequestAddressesAreValidatedAtEnrollment(t *testing.T) {
	p := store.EnrollmentProfile{Identity: "web-dns", DNS: []string{"old.example.org"}}
	names, err := buildNames(p, enrollmentInput{CommonName: "192.0.2.20", DNS: []string{"new.example.org"}, IPs: []string{"192.0.2.20", "2001:db8::2"}})
	if err != nil || names.subject != "192.0.2.20" || len(names.labels) != 3 {
		t.Fatalf("request with new addresses: %v, %v", names, err)
	}
	for _, in := range []enrollmentInput{
		{DNS: []string{"https://test.example.org"}},
		{DNS: []string{"192.0.2.999"}},
		{DNS: []string{"a.example.org", "A.example.org"}},
		{IPs: []string{"2001:db8::2", "2001:0db8:0:0:0:0:0:2"}},
		{IPs: []string{"192.0.2.400"}},
		{},
	} {
		if _, err := buildNames(p, in); err == nil {
			t.Errorf("accepted invalid or duplicate SANs: %+v", in)
		}
	}
	if _, err := buildNames(store.EnrollmentProfile{Identity: "user-upn"}, enrollmentInput{Owner: "demo", DNS: []string{"new.example.org"}}); err == nil {
		t.Fatal("accepted DNS on a user-only template")
	}
}
