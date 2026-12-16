package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestPGAdminRoleLifecycle(t *testing.T) {
	p, ctx := distTestStore(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	check(p.UpsertAdminAccount(ctx, "root", "hash", "super_admin"))
	check(p.UpsertSite(ctx, Site{Name: "east"}))
	revision := func() int64 {
		var result int64
		check(p.pool.QueryRow(ctx, "SELECT coalesce(max(version),0) FROM config_versions").Scan(&result))
		return result
	}
	before := revision()
	role, err := p.SaveAdminRole(ctx, "root", AdminRole{ID: "custom_12345678901234567890123456789012", Name: "Operations-east", Permissions: []string{"authentication-log.view"}}, false)
	check(err)
	if role.Revision != 1 {
		t.Fatal(role.Revision)
	}
	_, err = p.SaveAdminRole(ctx, "root", AdminRole{ID: "custom_99995678901234567890123456789012", Name: "operations-east", Permissions: role.Permissions}, false)
	if !errors.Is(err, ErrObjectExists) {
		t.Fatalf("case-folded duplicate: %v", err)
	}
	upsert := func(user string, scope AdminScope) error {
		return p.UpsertScopedAdminAccount(ctx, user, "hash", role.ID, scope, role.Revision)
	}
	if err := upsert("root", AdminScope{Sites: []string{"east"}}); !errors.Is(err, ErrLastLocalAdmin) {
		t.Fatalf("last administrator: %v", err)
	}
	for _, scope := range []AdminScope{{Sites: []string{"missing"}}, {Sites: []string{"east"}, Portals: []string{"unknown"}}} {
		if !errors.Is(upsert("user", scope), ErrRoleScope) {
			t.Errorf("invalid assignment %v", scope)
		}
		if _, err := p.LookupAdmin(ctx, "user"); !errors.Is(err, ErrNotFound) {
			t.Errorf("binding failure did not roll back account: %v", err)
		}
	}
	check(upsert("user", AdminScope{Sites: []string{"east"}}))
	r, scope, err := p.ResolveAdminRole(ctx, "user", role.ID)
	check(err)
	if !slices.Equal(scope.Sites, []string{"east"}) || scope.GlobalAccess || r.ID != role.ID {
		t.Fatal(r, scope)
	}
	list, err := p.ListAdminRoles(ctx)
	check(err)
	if len(list) != 1 || list[0].Assigned != 1 {
		t.Fatal(list)
	}
	if _, err = p.SaveAdminRole(ctx, "root", role, true); !errors.Is(err, ErrRoleInUse) {
		t.Fatalf("deleted assigned role: %v", err)
	}
	token := []byte("test-session")
	check(p.CreateSession(ctx, Session{TokenHash: token, Username: "user", ExpiresAt: time.Now().Add(time.Hour)}))
	next := role
	next.Permissions = []string{"active-sessions.view"}
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := p.SaveAdminRole(ctx, "root", next, false); results <- err }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, ErrRoleRevision) {
		t.Fatalf("concurrent edits: %v %v", first, second)
	}
	if _, err = p.LookupSession(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Fatalf("session not revoked: %v", err)
	}
	if !errors.Is(upsert("user", scope), ErrRoleRevision) {
		t.Fatal("stale assignment allowed")
	}
	r, _, err = p.ResolveAdminRole(ctx, "user", role.ID)
	check(err)
	if r.Revision != 2 || !slices.Equal(r.Permissions, next.Permissions) {
		t.Fatal(r)
	}
	check(p.UpsertAdminAccount(ctx, "user", "", "auditor"))
	bindings, err := p.AdminRoleBindings(ctx)
	check(err)
	if len(bindings) != 0 {
		t.Fatalf("stale bindings %v", bindings)
	}
	_, err = p.SaveAdminRole(ctx, "root", r, true)
	check(err)
	var audit int
	check(p.pool.QueryRow(ctx, `SELECT count(*) FROM admin_audit WHERE action LIKE 'admin.role.%' AND detail->>'id'=$1`, role.ID).Scan(&audit))
	if audit != 3 || before != revision() {
		t.Fatalf("role audits=%d network revision %d -> %d", audit, before, revision())
	}
}

func TestPGAdminSitesNotReused(t *testing.T) {
	p, ctx := distTestStore(t)
	if err := p.UpsertSite(ctx, Site{Name: "branch"}); err != nil {
		t.Fatal(err)
	}
	r, err := p.SaveAdminRole(ctx, "root", AdminRole{ID: "custom_01928374650192837465019283746501", Name: "branch", Permissions: []string{"portal.view"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = p.UpsertScopedAdminAccount(ctx, "u", "hash", r.ID, AdminScope{Sites: []string{"branch"}, Portals: []string{"default"}}, r.Revision); err != nil {
		t.Fatal(err)
	}
	if err = p.DeleteSite(ctx, "branch"); err != nil {
		t.Fatal(err)
	}
	if err = p.UpsertSite(ctx, Site{Name: "branch"}); err != nil {
		t.Fatal(err)
	}
	_, scope, err := p.ResolveAdminRole(ctx, "u", r.ID)
	if err != nil || len(scope.Sites) != 0 {
		t.Fatalf("reused site permission: %v %v", scope, err)
	}
	if _, err = p.pool.Exec(ctx, `UPDATE admin_role_bindings SET valid_until=now()-interval '1 second' WHERE username='u'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err = p.ResolveAdminRole(ctx, "u", r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired permission: %v", err)
	}
}
