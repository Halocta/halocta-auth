package sidecar

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"halocta/internal/model"
)

// Simulate the coordinator boundary; PostgreSQL admission is covered in store.
type gatewayGrantCoordinator struct {
	mu          sync.Mutex
	grant       model.PortalGrant
	activations int
	fail        bool
}

func (db *gatewayGrantCoordinator) PortalGrant(ctx context.Context, r model.PortalGrantRequest) (model.PortalGrantResult, error) {
	db.mu.Lock()
	defer db.mu.Unlock()
	if ctx.Err() != nil || db.fail {
		return model.PortalGrantResult{}, ctx.Err()
	}
	g := r.Grant
	switch r.Action {
	case "reserve":
		g.State = "reserved"
		g.ExpiresAt = time.Now().Add(45 * time.Second)
		db.grant = g
	case "lookup":
		if db.grant.State != "active" || db.grant.MAC != g.MAC || db.grant.Network != g.Network {
			return model.PortalGrantResult{}, nil
		}
	case "activate":
		if db.grant.State != "reserved" || db.grant.ID != g.ID {
			return model.PortalGrantResult{}, nil
		}
		db.activations++
		db.grant.State = "active"
		db.grant.ExpiresAt = time.Now().Add(10 * time.Minute)
		db.grant.RememberUntil = time.Now().Add(5 * time.Minute)
	case "check":
		if g.ID != db.grant.ID || db.grant.State == "revoked" {
			return model.PortalGrantResult{}, nil
		}
	default:
		return model.PortalGrantResult{}, nil
	}
	out := db.grant
	return model.PortalGrantResult{Allowed: true, Grant: &out}, nil
}

func managedGatewayLab(t *testing.T) (gatewayTestClient, *gatewayGrantCoordinator) {
	t.Helper()
	l := gatewayLab(t)
	db := &gatewayGrantCoordinator{}
	l.p.deps.PortalGrants = db
	l.cfg.UserGroups = []model.UserGroup{{Name: "guests"}}
	l.cfg.EndpointGroups = []model.EndpointGroup{{Name: "visitor-devices"}}
	l.cfg.Portal.LoginGroups = []string{"guests"}
	l.cfg.Portal.DeviceAccess = map[string]model.PortalDeviceAccess{
		"password": {EndpointGroup: "visitor-devices", Minutes: 10, RememberMinutes: 5},
	}
	l.cfg.Policies[0].Match.EndpointGroups = []string{"visitor-devices"}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	return gatewayTestClient{t, l}, db
}

const gatewayGrantAPI = "/portal/api/gateways/branch/grants"

func gatewayRecords(t *testing.T, c gatewayTestClient) []portalGatewayGrant {
	t.Helper()
	raw := c.request("GET", gatewayGrantAPI, portalTestGatewayKey, "", 200)
	var out struct {
		Grants []portalGatewayGrant `json:"grants"`
	}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		t.Fatal(err)
	}
	return out.Grants
}

func TestGatewayPortalGrantApprovalAndReuse(t *testing.T) {
	c, db := managedGatewayLab(t)
	path := c.start("198.51.100.10")
	c.request("POST", path, "", "method=password&username=bob&password=correct", 303)
	items := gatewayRecords(t, c)
	if len(items) != 1 || items[0].Applied || items[0].AccessUntil == nil || items[0].Expires.After(db.grant.ExpiresAt) ||
		time.Until(*items[0].AccessUntil) < 80*time.Second || db.activations != 0 {
		t.Fatalf("unexpected tentative grant: %+v", items)
	}
	if c.start("198.51.100.10") != path {
		t.Fatal("pending ticket replaced")
	}
	pending := c.start("198.51.100.11")
	if s, ok := c.l.p.lookup(strings.TrimPrefix(pending, "/portal/")); !ok || s.state != "pending" {
		t.Fatal("reservation used for reconnect")
	}
	ack := gatewayGrantAPI + "/" + strings.TrimPrefix(path, "/portal/")
	c.request("PUT", ack, portalTestGatewayKey, "", 204)
	c.request("PUT", ack, portalTestGatewayKey, "", 204)
	if db.activations != 1 {
		t.Fatal("duplicate ACK extended a grant")
	}
	items = gatewayRecords(t, c)
	if len(items) != 1 || !items[0].Applied || items[0].AccessUntil != nil || time.Until(items[0].Expires) < 80*time.Second || time.Until(items[0].Expires) > 90*time.Second {
		t.Fatalf("confirmed session lost policy timeout: %+v", items)
	}
	reconnected := c.start("198.51.100.12")
	token := strings.TrimPrefix(reconnected, "/portal/")
	s, ok := c.l.p.lookup(token)
	if !ok || s.state != "reauth" || s.deviceGrant.ID != db.grant.ID || s.actor != "bob" {
		t.Fatalf("remembered device not resumed: %s", s.state)
	}
	c.request("PUT", gatewayGrantAPI+"/"+token, portalTestGatewayKey, "", 204)
	if db.activations != 1 {
		t.Fatal("reconnect renewed initial device permission")
	}
	db.grant.State = "revoked"
	if items := gatewayRecords(t, c); len(items) != 0 {
		t.Fatal("revoked grant reached gateway")
	}
	if p := c.start("198.51.100.12"); p == reconnected {
		t.Fatal("revoked grant retained a connected landing page")
	}
}

func TestGatewayPortalGrantCoordinatorUnavailable(t *testing.T) {
	c, db := managedGatewayLab(t)
	path := c.start("198.51.100.10")
	c.request("POST", path, "", "method=password&username=bob&password=correct", 303)
	db.fail = true
	c.request("PUT", gatewayGrantAPI+"/"+strings.TrimPrefix(path, "/portal/"), portalTestGatewayKey, "", 409)
	if items := gatewayRecords(t, c); len(items) != 0 || db.activations != 0 {
		t.Fatal("unconfirmed grant escaped")
	}
	if p := c.start("198.51.100.10"); p == path {
		t.Fatal("unavailable grant retained")
	}
}
