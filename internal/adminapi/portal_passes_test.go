package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/sitenode"
	"halocta/internal/snapshot"
	"halocta/internal/store"
)

type passDeliveryStore struct {
	*deliveryStore
	pass model.PortalPass
}

func (db *passDeliveryStore) CreatePortalPass(_ context.Context, site string, p model.PortalPass) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if site != "east" {
		return store.ErrNotFound
	}
	if db.pass.Username != "" {
		return store.ErrPortalPassExists
	}
	db.pass = p
	db.version++
	return nil
}

func (db *passDeliveryStore) RevokePortalPass(_ context.Context, site, username string) error {
	db.mu.Lock()
	defer db.mu.Unlock()
	if site != "east" || db.pass.Username != username {
		return store.ErrNotFound
	}
	db.pass = model.PortalPass{}
	db.version++
	return nil
}

func (db *passDeliveryStore) ListPortalPasses(_ context.Context, site string) ([]model.PortalPass, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if site != "east" || db.pass.Username == "" {
		return nil, nil
	}
	// Even an adapter returning the full internal type must not leak its hash.
	return []model.PortalPass{db.pass}, nil
}

func (db *passDeliveryStore) ActivePortalPasses(ctx context.Context, site, hash string) ([]model.PortalPass, error) {
	if hash != tokenHash(site+"-token") {
		return nil, store.ErrNotFound
	}
	return db.ListPortalPasses(ctx, site)
}

func TestPortalPassManagement(t *testing.T) {
	_, _, base := testDelivery(t)
	db := &passDeliveryStore{deliveryStore: base}
	db.cfg.Portal = &model.PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "visitors", Password: true}
	db.sites["east"] = store.Site{Name: "east", Settings: json.RawMessage(`{"portal_passes":[{"username":"stale","hash":"$argon2id$stale"}]}`)}
	api := NewServer(db, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	auditor := login(t, ts, "audit", "password1")
	const path = "/v1/sites/east/portal-passes"
	const secret = "visitor-test-only"
	const valid = `{"username":"visitor","password":"` + secret + `","minutes":45,"expires_at":"2099-03-04T14:30:00+08:00"}`
	request := func(method, url, token, body string, status int) string {
		t.Helper()
		code, raw := call(t, ts, method, url, token, body)
		if code != status {
			t.Fatalf("%s %s returned %d, want %d", method, url, code, status)
		}
		if strings.Contains(raw, secret) || strings.Contains(raw, "$argon2") || strings.Contains(raw, `"hash"`) {
			t.Fatal("management response exposed credentials")
		}
		return raw
	}
	request("GET", path, "", "", 401)
	request("GET", path, auditor, "", 403)
	request("POST", path, auditor, valid, 403)
	request("POST", path+"/revoke", auditor, `{"username":"visitor"}`, 403)
	for _, body := range []string{
		strings.Replace(valid, "visitor", "bad username", 1), strings.Replace(valid, secret, "short", 1),
		strings.Replace(valid, "45", "1441", 1), strings.Replace(valid, "45", "1.5", 1),
		strings.Replace(valid, "2099", "2000", 1), strings.Replace(valid, "+08:00", "", 1),
		strings.Replace(valid, `"password"`, `"hash"`, 1), valid + "{}",
		`{"username":"visitor","password":"valid-test","minutes":20}`,
	} {
		request("POST", path, admin, body, 400)
	}
	if !strings.Contains(request("GET", path, admin, "", 200), `"passes":[]`) {
		t.Fatal("empty response must be an array")
	}
	request("POST", path, admin, valid, 201)
	request("POST", path, admin, valid, 409)
	if !strings.Contains(request("GET", path, admin, "", 200), `"minutes":45`) {
		t.Fatal("missing issued pass")
	}
	request("GET", "/v1/sites", admin, "", 200)
	request("GET", "/v1/config", admin, "", 200)
	db.mu.Lock()
	db.cfg.Site = &model.SiteSettings{PortalPasses: []model.PortalPass{db.pass}}
	db.mu.Unlock()
	request("GET", "/v1/export", admin, "", 200)
	request("POST", "/v1/import", admin, `{"config":{"users":[{"username":"local"}],"site":{"portal_passes":[{"username":"guest"}]}}}`, 400)
	checkNode := func(site, service string, enabled, method, want bool) {
		t.Helper()
		db.mu.Lock()
		db.nodes[site].Services = []string{service}
		db.cfg.Portal.GatewayEnabled = enabled
		db.cfg.Portal.GuestPass = method
		db.mu.Unlock()
		code, raw := call(t, ts, "GET", "/v1/node/config", site+"-token", "")
		var snap nodeSnapshot
		if code != 200 || json.Unmarshal([]byte(raw), &snap) != nil || snap.Config.Site == nil || strings.Contains(raw, secret) {
			t.Fatalf("invalid node response for %s %s", site, service)
		}
		// The node agent serves the original management response unchanged.
		// Exercise the actual loader used by auth-sidecar, not just the wire DTO.
		local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(raw))
		}))
		defer local.Close()
		source := sitenode.NewSource(local.URL)
		cfg, version, err := source.LoadConfig(t.Context())
		if err != nil || version != snap.Version || cfg.Site == nil || source.Settings() == nil || len(source.Settings().PortalPasses) != 0 {
			t.Fatal("node source lost site settings or disclosed credentials")
		}
		runtime, err := snapshot.Build(version, cfg)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := runtime.PortalPass("visitor"); ok != want {
			t.Fatalf("unexpected runtime credential for %s %s", site, service)
		}
		passes := cfg.Site.PortalPasses
		if !want {
			if len(passes) != 0 || strings.Contains(raw, "$argon2") {
				t.Fatal("credential delivered outside selected site and service")
			}
			return
		}
		if len(passes) != 1 || len(snap.Settings.PortalPasses) != 0 || !identity.Verify(passes[0].Hash, secret) || passes[0].Minutes != 45 ||
			!passes[0].ExpiresAt.Equal(time.Date(2099, 3, 4, 6, 30, 0, 0, time.UTC)) {
			t.Fatal("authorized site did not receive a usable pass")
		}
	}
	checkNode("east", "radius", true, false, false)
	checkNode("east", "radius", false, true, false)
	checkNode("east", "tacacs", true, true, false)
	checkNode("west", "radius", true, true, false)
	checkNode("east", "radius", true, true, true)
	// Only a secondary portal accepts passes, and only after sponsor approval.
	db.mu.Lock()
	db.cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Meeting", PortalPath: "meeting", SourceNetworks: []string{"192.0.2.0/24"},
		SponsoredPass: true, SponsorGroup: "staff", GuestGroup: "visitors",
	}}
	db.mu.Unlock()
	checkNode("east", "radius", true, false, true)
	checkNode("east", "tacacs", true, false, false)
	checkNode("west", "radius", true, false, false)
	db.mu.Lock()
	db.cfg.Portal.Portals = nil
	db.mu.Unlock()
	request("POST", path+"/revoke", admin, `{"username":"visitor"}`, 200)
	request("POST", path+"/revoke", admin, `{"username":"visitor"}`, 404)
	checkNode("east", "radius", true, true, false)
	db.mu.Lock()
	defer db.mu.Unlock()
	audit, _ := json.Marshal(db.audits)
	if strings.Contains(string(audit), secret) || strings.Contains(string(audit), "$argon2") || !strings.Contains(string(audit), "site.portal-pass.revoke") {
		t.Fatal("unsafe or missing audit trail")
	}
}
