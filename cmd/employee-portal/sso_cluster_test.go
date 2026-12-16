package main

import (
	"os"
	"testing"
	"time"
)

// Supply two different, enabled node logins in a disposable initialized DB.
// The test writes expiring synthetic state and never requires a DBA credential.
func testClusterNodes(t *testing.T) (*ssoRuntime, *ssoRuntime) {
	t.Helper()
	a, b := os.Getenv("SSO_TEST_NODE_A_DSN_FILE"), os.Getenv("SSO_TEST_NODE_B_DSN_FILE")
	if a == "" || b == "" {
		t.Skip("two disposable SSO node DSN files required")
	}
	open := func(file string) *ssoRuntime {
		c, e := openSSORuntime(t.Context(), file)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(c.pool.Close)
		return c
	}
	first, second := open(a), open(b)
	identity := func(c *ssoRuntime) string {
		var name string
		if err := c.pool.QueryRow(t.Context(), "SELECT session_user::text WHERE public.sso_runtime_allowed()").Scan(&name); err != nil {
			t.Fatal("test node must be authorized", err)
		}
		return name
	}
	if identity(first) == identity(second) {
		t.Fatal("expected two distinct database login roles")
	}
	return first, second
}

func TestClusterAuthorizationCodeSingleConsumption(t *testing.T) {
	a, b := testClusterNodes(t)
	left, right := authState{pool: a.pool}, authState{pool: b.pool}
	id := digest(token())
	expiry := time.Now().Add(time.Minute)
	if err := left.put(t.Context(), "code", id, "fixture", expiry); err != nil {
		t.Fatal(err)
	}
	var value string
	if !right.get(t.Context(), "code", id, &value) || value != "fixture" {
		t.Fatal("second node could not read authorization code")
	}
	type result struct {
		consumed bool
		err      error
	}
	results := make(chan result, 2)
	for _, node := range []*authState{&left, &right} {
		go func() { ok, err := node.consume(t.Context(), "code", id); results <- result{ok, err} }()
	}
	wins := 0
	for range 2 {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if r.consumed {
			wins++
		}
	}
	if wins != 1 {
		t.Fatalf("code consumed %d times", wins)
	}
}
