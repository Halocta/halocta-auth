package adminapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type delegatedTestStore struct {
	*memStore
	roleStore // unused role management calls are not expected in these read tests
	role      store.AdminRole
	scope     store.AdminScope
}

func (m *delegatedTestStore) ResolveAdminRole(_ context.Context, user, id string) (store.AdminRole, store.AdminScope, error) {
	if user != "branch" || id != m.role.ID {
		return store.AdminRole{}, store.AdminScope{}, store.ErrNotFound
	}
	return m.role, m.scope, nil
}
func (m *delegatedTestStore) GetSetting(_ context.Context, section string) (json.RawMessage, error) {
	switch section {
	case "portal":
		return json.RawMessage(`{"portal_name":"hidden-default","sponsor_users":["private-admin"],"portals":[{"portal_name":"allowed","portal_path":"public","app_scope":"0123456789abcdef0123456789abcdef","sponsor_group":"secret-group"},{"portal_name":"hidden-other","portal_path":"other","app_scope":"1123456789abcdef0123456789abcdef"}]}`), nil
	case "admin":
		return json.RawMessage(`{"enabled":true,"default_role":"super_admin"}`), nil
	}
	return nil, store.ErrNotFound
}
func (m *delegatedTestStore) PutSetting(context.Context, string, json.RawMessage) error { return nil }

func TestDelegatedPermissions(t *testing.T) {
	if len(permissionCatalog) != 50 {
		t.Fatalf("page count %d", len(permissionCatalog))
	}
	for _, invalid := range [][]string{
		nil, {"admins.view"}, {"*"}, {"endpoints.edit"}, {"endpoints.view", "endpoints.edit"},
		{"shell-profiles.view", "shell-profiles.create"}, {"portal.view", "portal.revoke"},
		{"authentication-log.view", "authentication-log.view"},
	} {
		if validPermissions(invalid) == nil {
			t.Fatalf("accepted permissions %v", invalid)
		}
	}
	all := []string{"authentication-log.view", "portal.view", "portal.grants", "portal.revoke", "endpoint-groups.view", "endpoints.view", "endpoints.edit"}
	if err := validPermissions(all); err != nil {
		t.Fatal(err)
	}
	if actual := effectivePermissions(all, store.AdminScope{Sites: []string{"east", "west"}}); !slices.Equal(actual, []string{"authentication-log.view"}) {
		t.Fatal(actual)
	}
	if actual := effectivePermissions(all, store.AdminScope{GlobalAccess: true}); !slices.Equal(actual, all[4:]) {
		t.Fatal(actual)
	}
	if actual := effectivePermissions(all, store.AdminScope{Portals: []string{"default"}}); len(actual) != 0 {
		t.Fatal(actual)
	}
}

func TestDelegatedRoleRoutes(t *testing.T) {
	db := &delegatedTestStore{memStore: newMemStore(t), role: store.AdminRole{ID: "custom_0123456789abcdef0123456789abcdef", Name: "Branch", Permissions: []string{"authentication-log.view", "radius-authorization.view", "portal.view", "users.view"}}, scope: store.AdminScope{Sites: []string{"east"}, Portals: []string{"0123456789abcdef0123456789abcdef"}}}
	db.admins["branch"] = AdminAccount{Username: "branch", Role: db.role.ID, Hash: db.admins["admin"].Hash}
	api := NewServer(db, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	token := login(t, ts, "branch", "password1")
	assertStatus := func(path string, want int) string {
		t.Helper()
		status, body := call(t, ts, "GET", path, token, "")
		if status != want {
			t.Fatalf("%s => %d %s, want %d", path, status, body, want)
		}
		return body
	}
	me := assertStatus("/v1/me", 200)
	if !strings.Contains(me, "authentication-log.view") || strings.Contains(me, "users.view") || !strings.Contains(me, `"sites":["east"]`) {
		t.Fatal(me)
	}
	for _, path := range []string{"/v1/authlog?site=east", "/v1/access/local/authlog", "/v1/authzlog?protocol=radius", "/v1/access/local/authzlog?protocol=radius"} {
		assertStatus(path, 200)
	}
	for _, path := range []string{"/v1/authlog?site=west", "/v1/access/local/authlog?site=west", "/v1/authzlog", "/v1/authzlog?protocol=tacacs", "/v1/authzlog?protocol=radius&protocol=tacacs", "/v1/access/local/acct?protocol=tacacs", "/v1/access/observed/authlog", "/v1/access/local/configuration", "/v1/admins", "/v1/admin-roles", "/v1/roles", "/v1/config", "/v1/settings/admin", "/v1/users", "/v1/sessions", "/v1/sites/east/portal-grants?portal=public"} {
		assertStatus(path, 403)
	}
	portal := assertStatus("/v1/settings/portal", 200)
	if !strings.Contains(portal, "allowed") || strings.Contains(portal, "hidden") || strings.Contains(portal, "secret") || strings.Contains(portal, "private") {
		t.Fatal(portal)
	}
	for _, path := range []string{"/v1/endpoints", "/v1/policies/test", "/v1/portal/page-preview", "/v1/admins", "/v1/admin-roles", "/v1/sites/east/portal-grants/revoke"} {
		if code, _ := call(t, ts, "POST", path, token, "{}"); code != 403 {
			t.Fatalf("%s = %d", path, code)
		}
	}
	expired := time.Now().Add(-time.Minute)
	db.scope.ValidUntil = &expired
	assertStatus("/v1/me", 403)
	if status, _ := call(t, ts, "POST", "/v1/login", "", `{"username":"branch","password":"password1"}`); status != 401 {
		t.Fatal(status)
	}
}

func TestManagementIdentitiesProtected(t *testing.T) {
	db := &delegatedTestStore{memStore: newMemStore(t)}
	db.cfg.IdentitySources = []model.IdentitySource{{Name: "employees", Type: "ad", BindDN: "private-dn", BindPassword: "private-password", BaseDN: "private-base"}}
	db.cfg.Users = []model.User{{Username: "network-user", Hash: db.admins["admin"].Hash}}
	db.admins["pa"] = AdminAccount{Username: "pa", Role: "policy_admin", Hash: db.admins["admin"].Hash}
	ts := httptest.NewServer(NewServer(db, time.Hour, nil).Handler())
	defer ts.Close()
	token := login(t, ts, "pa", "password1")
	if code, body := call(t, ts, "GET", "/v1/identity-sources", token, ""); code != 200 || !strings.Contains(body, "employees") || strings.Contains(body, "private-") {
		t.Fatal(code, body)
	}
	for _, path := range []string{"/v1/users", "/v1/identity-sources", "/v1/identity-sources/test", "/v1/admin-access/probe"} {
		if code, _ := call(t, ts, "POST", path, token, "{}"); code != 403 {
			t.Fatalf("policy admin write %s = %d", path, code)
		}
	}
	if code, _ := call(t, ts, "POST", "/v1/login", "", `{"username":"network-user","password":"password1"}`); code != 401 {
		t.Fatalf("network user inherited default directory role: %d", code)
	}
}

func TestManagementReaderRedaction(t *testing.T) {
	ts, db, _ := testServer(t)
	db.admins["reader"] = AdminAccount{Username: "reader", Role: "auditor", Hash: db.admins["admin"].Hash}
	db.cfg.Users = []model.User{{Username: "sample", Hash: "hidden-hash", MFASecret: "hidden-totp", NTHash: "hidden-nt"}}
	db.cfg.Devices = []model.Device{{Name: "sample-device", RadiusSecret: "hidden-radius", TacacsKey: "hidden-tacacs"}}
	db.cfg.TacacsProfiles = []model.TacacsProfile{{Name: "profile", EnablePassword: "hidden-enable"}}
	db.cfg.Portal = &model.PortalSettings{SponsorUsers: []string{"hidden-owner"}, Portals: []model.PortalSettings{{SponsorDirectory: []model.PortalSponsor{{Principal: "hidden-employee"}}}}}
	token := login(t, ts, "reader", "password1")
	for _, path := range []string{"/v1/config", "/v1/access/local/configuration", "/v1/users", "/v1/devices", "/v1/tacacs-profiles"} {
		if status, body := call(t, ts, "GET", path, token, ""); status != 200 || strings.Contains(body, "hidden-") {
			t.Fatalf("reader data %s: %d %s", path, status, body)
		}
	}
	if len(db.cfg.Portal.Portals[0].SponsorDirectory) == 0 {
		t.Fatal("redaction mutated original snapshot")
	}
}

type managementBoundaryStore struct {
	*memStore
	adminStore
}

func TestManagementBoundary(t *testing.T) {
	db := &managementBoundaryStore{memStore: newMemStore(t)}
	db.admins["recovery"] = AdminAccount{Username: "recovery", Hash: db.admins["admin"].Hash, Role: "super_admin"}
	ts := httptest.NewServer(NewServer(db, time.Hour, nil).Handler())
	defer ts.Close()
	token := login(t, ts, "admin", "password1")
	for _, req := range []struct {
		method, path, body string
		want               int
	}{
		{"PUT", "/v1/admins/admin", `{"role":"auditor"}`, 409},
		{"POST", "/v1/admins", `{"username":"admin","role":"policy_admin"}`, 409},
		{"DELETE", "/v1/admins/admin", "", 400},
	} {
		if code, _ := call(t, ts, req.method, req.path, token, req.body); code != req.want {
			t.Errorf("%s %s: %d", req.method, req.path, code)
		}
	}
	for _, role := range []string{"policy_admin", "operator", "auditor"} {
		db.admins[role] = AdminAccount{Username: role, Hash: db.admins["admin"].Hash, Role: role}
		token := login(t, ts, role, "password1")
		for _, path := range []string{"/v1/admins", "/v1/roles", "/v1/admin-roles", "/v1/settings/admin"} {
			if code, _ := call(t, ts, "GET", path, token, ""); code != 403 {
				t.Errorf("%s: %s = %d", role, path, code)
			}
		}
		if code, body := call(t, ts, "GET", "/v1/me", token, ""); code != 200 || strings.Contains(body, "admin-access.view") || strings.Contains(body, "admins.view") || strings.Contains(body, "rbac.view") {
			t.Fatalf("%s me=%s", role, body)
		}
	}
}
