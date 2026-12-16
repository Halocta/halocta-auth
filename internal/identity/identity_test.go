package identity

import (
	"strings"
	"sync"
	"testing"
	"time"

	"halocta/internal/model"
)

var testParams = Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}

func TestHashVerifyRoundTrip(t *testing.T) {
	h, err := HashWith(testParams, "correct horse battery staple")
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if !strings.HasPrefix(h, "$argon2id$") {
		t.Fatalf("not a PHC argon2id string: %q", h)
	}
	if !Verify(h, "correct horse battery staple") {
		t.Error("correct password failed")
	}
	if Verify(h, "wrong password") {
		t.Error("wrong password verified")
	}
}

func TestHashSaltsRandomly(t *testing.T) {
	a, _ := HashWith(testParams, "same")
	b, _ := HashWith(testParams, "same")
	if a == b {
		t.Fatal("two hashes of one password are identical: salt not random")
	}
}

func TestVerifyMalformedHash(t *testing.T) {
	cases := []string{
		"",
		"not-a-hash",
		"$argon2i$v=19$m=64,t=1,p=1$AAAA$AAAA",   // wrong algorithm
		"$argon2id$v=999$m=64,t=1,p=1$AAAA$AAAA", // wrong version
		"$argon2id$v=19$m=bad,t=1,p=1$AAAA$AAAA", // bad params
		"$argon2id$v=19$m=64,t=1,p=1$!!$AAAA",    // bad salt b64
		"$argon2id$v=19$m=64,t=1,p=1$AAAA$!!",    // bad key b64
	}
	for _, h := range cases {
		if Verify(h, "x") {
			t.Errorf("malformed hash %q verified", h)
		}
	}
}

func TestLocalProvider(t *testing.T) {
	hash, _ := HashWith(testParams, "pw1")
	local := NewLocal([]model.User{
		{Username: "alice", Hash: hash},
		{Username: "bob", Hash: hash, Disabled: true},
	})

	if !local.VerifyPassword("alice", "pw1") {
		t.Error("alice/pw1 should verify")
	}
	if local.VerifyPassword("alice", "nope") {
		t.Error("wrong password verified")
	}
	// Disabled and unknown users both fail without distinguishing.
	if local.VerifyPassword("bob", "pw1") {
		t.Error("disabled user verified")
	}
	if local.VerifyPassword("ghost", "pw1") {
		t.Error("unknown user verified")
	}
	if _, ok := local.Lookup("ghost"); ok {
		t.Error("unknown user found")
	}
}

// TestRehashMigration: a login against a hash with outdated parameters
// verifies, then hands (old, new) to the hook in the background.
func TestRehashMigration(t *testing.T) {
	oldP := Params{Memory: 1024, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}
	oldHash, err := HashWith(oldP, "pw1")
	if err != nil {
		t.Fatal(err)
	}
	local := NewLocal([]model.User{{Username: "alice", Hash: oldHash}})

	type swap struct{ user, old, new string }
	swaps := make(chan swap, 1)
	local.SetRehash(func(user, oldH, newH string) { swaps <- swap{user, oldH, newH} })

	if !local.VerifyPassword("alice", "pw1") {
		t.Fatal("verify failed")
	}
	select {
	case s := <-swaps:
		if s.user != "alice" || s.old != oldHash {
			t.Fatalf("rehash args: %+v", s)
		}
		// The new hash verifies with the same password and carries the
		// current cost factors.
		if ok, p := VerifyWithParams(s.new, "pw1"); !ok || !costMatches(p, DefaultParams) {
			t.Errorf("migrated hash wrong: ok=%v params=%+v", ok, p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rehash hook not called")
	}
}

// TestVerifyConcurrencyGate: more concurrent verifications than slots just
// queue — all still succeed.
func TestVerifyConcurrencyGate(t *testing.T) {
	hash, err := Hash("pw")
	if err != nil {
		t.Fatal(err)
	}
	local := NewLocal([]model.User{{Username: "u", Hash: hash}})
	var wg sync.WaitGroup
	okays := make([]bool, 16)
	for i := range okays {
		wg.Add(1)
		go func(i int) { defer wg.Done(); okays[i] = local.VerifyPassword("u", "pw") }(i)
	}
	wg.Wait()
	for i, ok := range okays {
		if !ok {
			t.Errorf("concurrent verify %d failed", i)
		}
	}
}

// BenchmarkArgon2Variants measures the per-verification cost of the shipping
// parameters (RFC 9106 recommendation) against two common lighter choices
// (halved cost and the OWASP minimum). Throughput scales inversely; the
// right pick is a security/capacity decision, made possible by lazy re-hash.
func BenchmarkArgon2Variants(b *testing.B) {
	variants := []struct {
		name string
		p    Params
	}{
		{"rfc9106_m64_t3_p4", Params{Memory: 64 * 1024, Time: 3, Threads: 4, SaltLen: 16, KeyLen: 32}},
		{"halved_m32_t2_p2", Params{Memory: 32 * 1024, Time: 2, Threads: 2, SaltLen: 16, KeyLen: 32}},
		{"owasp_m19_t2_p1", Params{Memory: 19 * 1024, Time: 2, Threads: 1, SaltLen: 16, KeyLen: 32}},
	}
	for _, v := range variants {
		h, err := HashWith(v.p, "bench-password")
		if err != nil {
			b.Fatal(err)
		}
		b.Run(v.name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if !Verify(h, "bench-password") {
					b.Fatal("verify failed")
				}
			}
		})
	}
}

func TestLocalExpiryAppliedAtAuthentication(t *testing.T) {
	hash, err := HashWith(testParams, "a valid password")
	if err != nil {
		t.Fatal(err)
	}
	for _, expired := range []bool{false, true} {
		end := time.Now().Add(time.Hour)
		if expired {
			end = time.Now().Add(-time.Second)
		}
		l := NewLocal([]model.User{{Username: "alex", Hash: hash, ExpiresAt: &end}})
		u, ok := l.Lookup("alex")
		if !ok || u.Disabled != expired || l.VerifyPassword("alex", "a valid password") == expired {
			t.Fatalf("local expiry was not enforced, expired=%v", expired)
		}
	}
}
