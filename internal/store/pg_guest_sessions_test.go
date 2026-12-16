package store

import (
	"maps"
	"testing"
)

func TestGuestSessionScope(t *testing.T) {
	f := testGrantStore(t)
	hashes := []string{"token-one", "token-other", "token-limited", "unknown"}
	p, v, nodes, err := f.pg.GuestSessionScope(f.ctx, hashes)
	if err != nil || p.ByPath("office") == nil || v != f.grant.Version || !maps.Equal(nodes, map[string]string{"token-one": "east", "token-other": "west"}) {
		t.Fatalf("guest session scope: %v %v %v", v, nodes, err)
	}
	for _, sites := range [][]string{{"east"}, {}} {
		_, _, allowed, err := f.pg.GuestSessionScope(WithManagementScope(f.ctx, sites, nil), hashes)
		if err != nil || len(allowed) != len(sites) || len(sites) > 0 && allowed["token-one"] != "east" {
			t.Fatalf("site isolation: %v %v", allowed, err)
		}
	}
	f.exec(t, "UPDATE nodes SET disabled=true WHERE id='one'; UPDATE nodes SET token_hash='replaced' WHERE id='other'")
	if _, _, nodes, err := f.pg.GuestSessionScope(f.ctx, hashes); err != nil || len(nodes) != 0 {
		t.Fatalf("disabled or replaced node: %v %v", nodes, err)
	}
}
