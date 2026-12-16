package adminapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type guestSessionStore struct {
	*deliveryStore
	roleStore
}

const lobbyIdentity = "0123456789abcdef0123456789abcdef"

func (db *guestSessionStore) ResolveAdminRole(_ context.Context, user, id string) (store.AdminRole, store.AdminScope, error) {
	perms := []string{"active-sessions.view", "portal.view"}
	if user == "desk" {
		perms = append(perms, "portal.grants")
	}
	return store.AdminRole{ID: id, Name: "Reception", Permissions: perms}, store.AdminScope{Sites: []string{"east"}, Portals: []string{lobbyIdentity}}, nil
}

func (db *guestSessionStore) GuestSessionScope(_ context.Context, hashes []string) (model.PortalSettings, int64, map[string]string, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	eligible := map[string]string{}
	for _, n := range db.nodes {
		if !n.Disabled {
			eligible[n.tokenHash] = n.Site
		}
	}
	return *db.cfg.Portal, db.version, eligible, nil
}

func TestGuestSessionVisibility(t *testing.T) {
	_, _, base := testDelivery(t)
	db := &guestSessionStore{deliveryStore: base}
	db.cfg.Portal.Portals = []model.PortalSettings{{PortalPath: "lobby", AppScope: lobbyIdentity}}
	for _, u := range []string{"operator1", "desk"} {
		db.admins[u] = AdminAccount{Username: u, Role: "custom_0123456789abcdef0123456789abcdef", Hash: db.admins["admin"].Hash}
	}
	api := NewServer(db, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	auditor := login(t, ts, "audit", "password1")
	desk := login(t, ts, "desk", "password1")
	ops := login(t, ts, "operator1", "password1")
	const read = "/v1/sessions/guests"
	const write = "/v1/node/guest-sessions"
	request := func(path, token, body string, want int) string {
		t.Helper()
		method := "GET"
		if body != "" {
			method = "POST"
		}
		status, raw := call(t, ts, method, path, token, body)
		if status != want {
			t.Fatalf("%s: got %d, want %d: %s", path, status, want, raw)
		}
		return raw
	}
	now := time.Now()
	a := model.GuestSession{Portal: "lobby", Source: "gateway", Method: "self-register", Visitor: "东区访客", Company: "测试公司", Device: "entry", Policy: "guest-only", MAC: "02:00:00:00:00:01", NAS: "192.0.2.1", IP: "198.51.100.11", StartedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	b := a
	b.Portal, b.Visitor, b.Method, b.Approver = "default", "private-visitor", "sponsor", "private-sponsor"
	expired := a
	expired.Visitor, expired.ExpiresAt = "already-expired", now.Add(-time.Second)
	payload := func(rows ...model.GuestSession) string {
		raw, _ := json.Marshal(model.GuestSessionReport{Version: 1, Sessions: append([]model.GuestSession{}, rows...)})
		return string(raw)
	}
	east := payload(a, b, expired)
	request(write, admin, east, 401)
	request(write, "east-token", strings.Replace(east, `"visitor"`, `"phone"`, 1), 400)
	request(write, "east-token", strings.Replace(east, `"sessions"`, `"site":"west","sessions"`, 1), 400)
	request(write, "east-token", strings.Replace(east, a.MAC, "invalid", 1), 400)
	request(write, "east-token", east+"{}", 400)
	request(write, "east-token", east, 200)
	west := a
	west.Visitor = "west-only"
	request(write, "west-token", payload(west), 200)
	request(read, "", "", 401)
	request(read, auditor, "", 403)
	request(read, ops, "", 403)
	full := request(read, admin, "", 200)
	if !strings.Contains(full, a.Visitor) || !strings.Contains(full, b.Approver) || !strings.Contains(full, west.Visitor) || strings.Contains(full, "already-expired") || strings.Contains(full, tokenHash("east-token")) {
		t.Fatal(full)
	}
	request(read+"?site=west&portal=default", desk, "", 403)
	scoped := request(read, desk, "", 200)
	if !strings.Contains(scoped, a.Visitor) || !strings.Contains(scoped, `"reporting_nodes":1`) || strings.Contains(scoped, "private-") || strings.Contains(scoped, "west-only") {
		t.Fatal(scoped)
	}
	if got := api.guestSessions.recent(now.Add(guestReportTTL+time.Second), nil, false); len(got) != 0 {
		t.Fatal("stale node remained visible")
	}
	request(write, "east-token", payload(), 200)
	if raw := request(read, desk, "", 200); !strings.Contains(raw, `"sessions":[]`) {
		t.Fatal(raw)
	}
	request(write, "east-token", east, 200)
	db.mu.Lock()
	db.nodes["east"].Disabled = true
	db.mu.Unlock()
	if raw := request(read, admin, "", 200); strings.Contains(raw, a.Visitor) || !strings.Contains(raw, west.Visitor) {
		t.Fatal(raw)
	}
	db.mu.Lock()
	db.version++
	db.mu.Unlock()
	if raw := request(read, admin, "", 200); !strings.Contains(raw, `"sessions":[]`) {
		t.Fatal(raw)
	}
}
