package adminapi

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type grantDeliveryStore struct {
	*deliveryStore
	grant model.PortalGrant
}

func (d *grantDeliveryStore) PortalGrant(_ context.Context, n store.Node, hash string, r model.PortalGrantRequest) (model.PortalGrantResult, error) {
	if n.ID != "east" || n.Site != "east" || hash != tokenHash("east-token") {
		return model.PortalGrantResult{}, store.ErrNotFound
	}
	if r.Grant.Portal == "error" {
		return model.PortalGrantResult{}, errors.New("internal database details")
	}
	if r.Action == "lookup" && r.Grant.Portal == d.grant.Portal {
		return model.PortalGrantResult{Allowed: true, Grant: &d.grant}, nil
	}
	return model.PortalGrantResult{Reason: "portal grant denied"}, nil
}

func (d *grantDeliveryStore) ListPortalGrants(_ context.Context, site, portal, mac string) ([]model.PortalGrant, bool, error) {
	if site != "east" {
		return nil, false, store.ErrNotFound
	}
	if portal != d.grant.Portal || (mac != "" && d.grant.MAC != mac) {
		return nil, false, nil
	}
	return []model.PortalGrant{d.grant}, mac == "", nil
}

func (d *grantDeliveryStore) RevokePortalGrant(_ context.Context, site, portal, id string) error {
	if site != "east" || portal != d.grant.Portal || id != d.grant.ID {
		return store.ErrNotFound
	}
	return nil
}

func TestPortalGrantAPI(t *testing.T) {
	_, _, base := testDelivery(t)
	const id = "00112233445566778899aabbccddeeff"
	db := &grantDeliveryStore{deliveryStore: base, grant: model.PortalGrant{ID: id, Portal: "lobby", State: "active",
		Actor: "employee", MAC: "02:00:00:00:00:01", EndpointGroup: "guests", Owner: "private-owner",
		Network: "private-network", SponsorSID: "private-principal", RememberUntil: time.Now().Add(time.Minute)}}
	ts := httptest.NewServer(NewServer(db, time.Hour, nil).Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	audit := login(t, ts, "audit", "password1")
	request := func(method, path, token, body string, status int) string {
		t.Helper()
		code, raw := call(t, ts, method, path, token, body)
		if code != status {
			t.Fatalf("%s %s returned %d, expected %d: %s", method, path, code, status, raw)
		}
		if strings.Contains(raw, "internal database details") {
			t.Fatal("internal database details leaked")
		}
		return raw
	}
	const nodePath = "/v1/node/portal-grant"
	const lookup = `{"action":"lookup","grant":{"portal":"lobby"}}`
	request("POST", nodePath, "", lookup, 401)
	request("POST", nodePath, admin, lookup, 401)
	request("POST", nodePath, "west-token", lookup, 403)
	request("POST", nodePath+"?site=west", "east-token", lookup, 400)
	for _, body := range []string{
		`{"action":"lookup","site":"west"}`, `{"action":"lookup","grant":{"site":"west"}}`,
		`{"action":"revoke"}`, lookup + "{}", lookup + strings.Repeat(" ", 8192),
	} {
		request("POST", nodePath, "east-token", body, 400)
	}
	request("POST", nodePath, "east-token", strings.Replace(lookup, "lobby", "error", 1), 503)
	if raw := request("POST", nodePath, "east-token", strings.Replace(lookup, "lobby", "other", 1), 200); !strings.Contains(raw, `"allowed":false`) {
		t.Fatal(raw)
	}
	if raw := request("POST", nodePath, "east-token", lookup, 200); !strings.Contains(raw, `"allowed":true`) {
		t.Fatal(raw)
	}
	db.mu.Lock()
	db.nodes["east"].Services = []string{"tacacs"}
	db.mu.Unlock()
	request("POST", nodePath, "east-token", lookup, 403)

	const path = "/v1/sites/east/portal-grants"
	const query = path + "?portal=lobby"
	const revoke = path + "/revoke"
	const payload = `{"portal":"lobby","id":"` + id + `"}`
	request("GET", query, "", "", 401)
	request("GET", query, audit, "", 403)
	request("POST", revoke, audit, payload, 403)
	request("GET", path, admin, "", 400)
	request("GET", query+"&portal=other", admin, "", 400)
	request("GET", query+"&mac=invalid", admin, "", 400)
	request("GET", query+"&mac=020000000001&mac=020000000002", admin, "", 400)
	for _, format := range []string{"02:00:00:00:00:01", "02-00-00-00-00-01", "0200.0000.0001", "020000000001"} {
		if raw := request("GET", query+"&mac="+format, admin, "", 200); !strings.Contains(raw, id) || !strings.Contains(raw, `"truncated":false`) {
			t.Fatal(raw)
		}
	}
	if raw := request("GET", query+"&mac=020000000002", admin, "", 200); !strings.Contains(raw, `"grants":[]`) {
		t.Fatal(raw)
	}
	request("GET", strings.Replace(query, "east", "west", 1), admin, "", 404)
	if raw := request("GET", path+"?portal=other", admin, "", 200); !strings.Contains(raw, `"grants":[]`) {
		t.Fatal(raw)
	}
	raw := request("GET", query, admin, "", 200)
	for _, secret := range []string{"private-", "network", "sponsor_sid", "owner", "version", "device_limit", "limit_until"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("unnecessary management field %q in %s", secret, raw)
		}
	}
	for _, key := range []string{id, "guests", "remember_until", "employee", "active", `"truncated":true`} {
		if !strings.Contains(raw, key) {
			t.Fatalf("missing management field %q in %s", key, raw)
		}
	}
	request("POST", revoke, admin, `{"portal":"lobby","id":"bad"}`, 400)
	request("POST", revoke, admin, strings.Replace(payload, "lobby", "other", 1), 404)
	request("POST", strings.Replace(revoke, "east", "west", 1), admin, payload, 404)
	if raw := request("POST", revoke, admin, payload, 200); !strings.Contains(raw, `"revoked":true`) {
		t.Fatal(raw)
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	for _, entry := range db.audits {
		if entry.Username == "admin" && entry.Action == "site.portal-grant.revoke" && entry.Detail["id"] == id && entry.Detail["site"] == "east" && entry.Detail["portal"] == "lobby" {
			return
		}
	}
	t.Fatal("admin revocation not audited")
}
