package otp

import (
	"net/url"
	"testing"
	"time"
)

// RFC 6238 appendix B test vectors for the SHA-1 profile, truncated to the
// last 6 digits (full 8-digit vectors end with these).
func TestCodeRFC6238Vectors(t *testing.T) {
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"
	cases := []struct {
		t    int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1234567890, "005924"},
		{2000000000, "279037"},
	}
	for _, tc := range cases {
		got, err := Code(secret, tc.t)
		if err != nil {
			t.Fatalf("Code(%d): %v", tc.t, err)
		}
		if got != tc.want {
			t.Errorf("Code(%d) = %s, want %s", tc.t, got, tc.want)
		}
	}
}

func TestVerifyWindow(t *testing.T) {
	secret, _ := GenerateSecret()
	now := time.Unix(1_800_000_000, 0)

	code, err := Code(secret, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if !Verify(secret, code, now) {
		t.Error("current code rejected")
	}
	// One step of drift each way is accepted.
	prev, _ := Code(secret, now.Unix()-Step)
	if !Verify(secret, prev, now) {
		t.Error("previous step rejected")
	}
	next, _ := Code(secret, now.Unix()+Step)
	if !Verify(secret, next, now) {
		t.Error("next step rejected")
	}
	// Two steps out is rejected, as is a foreign code.
	far, _ := Code(secret, now.Unix()-2*Step)
	if Verify(secret, far, now) {
		t.Error("code from two steps ago accepted")
	}
	if Verify(secret, "000000", now) {
		// 1/1e6 chance of collision; regenerate to be sure.
		other, _ := GenerateSecret()
		oc, _ := Code(other, now.Unix())
		if Verify(secret, oc, now) {
			t.Error("foreign code accepted")
		}
	}
	if Verify(secret, "12345", now) || Verify(secret, "1234567", now) {
		t.Error("malformed code accepted")
	}
}

func TestSecretRoundTrip(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	// Secrets with lowercase and spaces still decode.
	mangled := " " + secret[:4] + " " + lower(secret[4:])
	if _, err := Code(mangled, 0); err != nil {
		t.Errorf("mangled secret rejected: %v", err)
	}
	if _, err := Code("not-base32!!", 0); err == nil {
		t.Error("garbage secret accepted")
	}
}

func TestURI(t *testing.T) {
	uri := URI("ABC234", "alice", "Halocta Auth")
	want := "otpauth://totp/Halocta%20Auth:alice?secret=ABC234&issuer=Halocta+Auth&digits=6&period=30"
	if uri != want {
		t.Errorf("URI = %s, want %s", uri, want)
	}
}

func TestURIDirectoryAccountAndIssuer(t *testing.T) {
	const issuer = "Home #1 & Branch"
	const account = "LAB\\ray.zhao@example.test"
	u, err := url.Parse(URI("ABC234", account, issuer))
	if err != nil {
		t.Fatal(err)
	}
	if u.Path != "/"+issuer+":"+account || u.Fragment != "" || u.Query().Get("issuer") != issuer || u.Query().Get("secret") != "ABC234" {
		t.Fatalf("provisioning URI does not round-trip: %v", u)
	}
}

func lower(s string) string {
	out := []byte(s)
	for i := range out {
		if out[i] >= 'A' && out[i] <= 'Z' {
			out[i] += 32
		}
	}
	return string(out)
}
