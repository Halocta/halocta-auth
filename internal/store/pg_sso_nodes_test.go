package store

import (
	"encoding/json"
	"testing"
)

func TestPGSSOInventoryOnFreshDatabase(t *testing.T) {
	pg, ctx := distTestStore(t)
	if _, err := pg.pool.Exec(ctx, `
		INSERT INTO sites(name) VALUES ('branch');
		INSERT INTO nodes(id,site,disabled) VALUES ('edge','branch',true),('local','global',false);
		UPDATE management_host SET agent_node='local';
		INSERT INTO sso_node_roles(target,site_node,db_role) VALUES
		  ('management',NULL,'qa_mgmt'), ('site/edge','edge','qa_branch'),
		  ('site/local','local','qa_local'), ('sso/west',NULL,'qa_west');`); err != nil {
		t.Fatal(err)
	}
	roles, err := pg.SSORoles(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []SSORole{
		{Target: "management", DBRole: "qa_mgmt", Site: "global", Host: "management"},
		{Target: "site/edge", DBRole: "qa_branch", Site: "branch", Host: "site/edge", NodeDisabled: true},
		{Target: "site/local", DBRole: "qa_local", Site: "global", Host: "management"},
		{Target: "sso/west", DBRole: "qa_west", Site: "global", Host: "sso/west"},
	}
	if len(roles) != len(want) {
		t.Fatalf("got %d roles, want %d", len(roles), len(want))
	}
	for i := range want {
		if roles[i] != want[i] {
			t.Errorf("role %d: got %+v, want %+v", i, roles[i], want[i])
		}
	}
	// No ANALYZE has run. A join to singleton metadata must not multiply
	// the estimate for a role by thousands and trigger costly JIT work.
	rows := func(query string) int64 {
		t.Helper()
		var raw []byte
		if err := pg.pool.QueryRow(ctx, "EXPLAIN (FORMAT JSON) "+query).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var plans []struct {
			Plan struct {
				Rows int64 `json:"Plan Rows"`
			}
		}
		if err := json.Unmarshal(raw, &plans); err != nil || len(plans) != 1 || plans[0].Plan.Rows <= 0 {
			t.Fatalf("invalid query plan: %s (%v)", raw, err)
		}
		return plans[0].Plan.Rows
	}
	inventory, base := rows(ssoRolesSQL), rows("SELECT * FROM sso_node_roles")
	if inventory > base*2 {
		t.Fatalf("estimated %d rows for an inventory of %d estimated roles", inventory, base)
	}
}
