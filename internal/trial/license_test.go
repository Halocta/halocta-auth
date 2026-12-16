package trial

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSignatureBindingAndLimits(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk := hex.EncodeToString(pub)
	id := strings.Repeat("1a", 32)
	claims := Claims{Customer: "客户 A", Installation: id, IssuedAt: 100, ExpiresAt: 200, GraceUntil: 300, MaxNodes: 2}
	data, _ := json.Marshal(claims)
	prefix := Prefix + base64.RawURLEncoding.EncodeToString(data)
	token := prefix + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(prefix)))
	for _, tc := range []struct {
		at      int64
		state   string
		wantErr error
		grow    bool
	}{
		{99, "future", ErrFuture, false}, {100, "active", nil, true}, {199, "active", nil, true},
		{200, "grace", nil, true}, {299, "grace", nil, true}, {300, "expired", ErrExpired, false},
	} {
		got, err := Verify(token, pk, id, time.Unix(tc.at, 0))
		if got.State != tc.state || !errors.Is(err, tc.wantErr) {
			t.Fatalf("%d: %s %v", tc.at, got.State, err)
		}
		for _, node := range []bool{true, false} {
			if (got.CheckGrowth(node) == nil) != tc.grow {
				t.Fatalf("growth at %d", tc.at)
			}
		}
		if tc.grow {
			got.Nodes = claims.MaxNodes
			if got.CheckGrowth(true) != ErrCapacity || got.CheckGrowth(false) != nil {
				t.Fatal("node cap should apply only to node registration")
			}
		}
	}
	for _, test := range []struct{ token, key, id string }{
		{"", pk, id}, {token, "", id}, {token, strings.Repeat("a", 64), id}, {token, pk, strings.Repeat("c", 64)},
		{token + "A", pk, id}, {strings.Replace(token, "v1.", "v2.", 1), pk, id}, {strings.Repeat("x", MaxSize+1), pk, id},
		{prefix + "a" + token[len(prefix):], pk, id},
	} {
		got, err := Verify(test.token, test.key, test.id, time.Unix(150, 0))
		if err == nil || got.Claims != nil || got.CheckGrowth(false) == nil {
			t.Fatal("unverified claims granted access")
		}
	}
}

func TestInvalidClaims(t *testing.T) {
	c := Claims{Customer: "demo", Installation: strings.Repeat("a", 64), IssuedAt: 100, ExpiresAt: 200, GraceUntil: 200, MaxNodes: 1}
	if c.Validate() != nil {
		t.Fatal("zero days of grace should work")
	}
	for _, mutate := range []func(*Claims){
		func(a *Claims) { a.MaxNodes = 0 }, func(a *Claims) { a.Customer = "invalid\nname" }, func(a *Claims) { a.Installation = "not an id" },
		func(a *Claims) { a.ExpiresAt = 99 }, func(a *Claims) { a.GraceUntil = 199 },
	} {
		bad := c
		mutate(&bad)
		if bad.Validate() == nil {
			t.Fatal("invalid claims accepted")
		}
	}
}
