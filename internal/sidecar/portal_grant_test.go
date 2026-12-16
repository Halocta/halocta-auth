package sidecar

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"halocta/internal/model"
)

// An opt-in coordinator shared by distinct node instances. Store, node channel
// and HTTP parsing have separate real-database and transport tests.
type cwaCoordinator struct {
	mu          sync.Mutex
	g           model.PortalGrant
	down        bool
	activations int
}

func (c *cwaCoordinator) PortalGrant(_ context.Context, req model.PortalGrantRequest) (model.PortalGrantResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.down {
		return model.PortalGrantResult{}, errors.New("offline")
	}
	g := req.Grant
	now := time.Now()
	switch req.Action {
	case "reserve":
		c.g = g
		c.g.State = "reserved"
		c.g.ExpiresAt = now.Add(45 * time.Second)
	case "activate":
		if c.g.State != "reserved" || g.ID != c.g.ID {
			return model.PortalGrantResult{}, nil
		}
		c.activations++
		c.g.State = "active"
		c.g.ExpiresAt = now.Add(time.Duration(c.g.Minutes) * time.Minute)
		c.g.RememberUntil = now.Add(time.Duration(c.g.RememberMinutes) * time.Minute)
	case "cancel":
		c.g.State = "revoked"
	case "lookup", "check":
		if c.g.State != "active" {
			return model.PortalGrantResult{}, nil
		}
	default:
		return model.PortalGrantResult{}, errors.New("unexpected coordinator call")
	}
	// Deliberately return even mismatched or expired data to exercise the node.
	out := c.g
	return model.PortalGrantResult{Allowed: true, Grant: &out}, nil
}

func managedCWALab(t *testing.T, c *cwaCoordinator) *portalLab {
	t.Helper()
	l := newPortalLab(t)
	l.cfg.Portal.GuestRegistration = "approval"
	l.cfg.Portal.DeviceAccess = map[string]model.PortalDeviceAccess{
		"registration": {EndpointGroup: "approved", Minutes: 2, RememberMinutes: 1},
		"password":     {EndpointGroup: "approved", Minutes: 2, RememberMinutes: 1},
	}
	l.cfg.UserGroups = []model.UserGroup{{Name: "staff"}, {Name: "guests"}}
	l.cfg.Portal.LoginGroups = []string{"staff"}
	for i := range l.cfg.Policies {
		l.cfg.Policies[i].Match.EndpointGroups = []string{"approved"}
	}
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	l.p.deps.PortalGrants = c
	return l
}

func (l *portalLab) cwaRequest(t *testing.T, expected string) authResponse {
	t.Helper()
	code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	if code != 200 || attrs["Filter-Id"] != expected {
		t.Fatalf("expected %s, got %d %v", expected, code, attrs)
	}
	return attrs
}
func (l *portalLab) submitCWA(t *testing.T, method string) int {
	t.Helper()
	l.cwaRequest(t, "WEB")
	var ticket string
	for _, s := range l.p.sessions {
		if s.key.audit == l.request.AuditID {
			ticket = s.token
			if method == "sponsor" {
				ticket = s.scan
			}
		}
	}
	w := l.form(ticket, l.p.cfg.Origin, url.Values{"method": {method}, "decision": {"approve"}, "username": {"alice"}, "password": {"correct"}})
	return w.Code
}

func TestPortalGrantCWAResumeAndRevoke(t *testing.T) {
	for _, tc := range []struct{ method, filter string }{{"sponsor", "guests"}, {"password", "staff"}} {
		t.Run(tc.method, func(t *testing.T) {
			c := &cwaCoordinator{}
			first := managedCWALab(t, c)
			if code := first.submitCWA(t, tc.method); code != http.StatusSeeOther || c.g.State != "reserved" || c.g.Actor != "alice" || c.g.Policy != tc.filter || first.commands != 1 {
				t.Fatalf("pending %d %+v", code, c.g)
			}
			// Neither browser success nor a CoA-ACK can unlock a different session.
			other := managedCWALab(t, c)
			other.request.AuditID = "before"
			other.cwaRequest(t, "WEB")
			first.cwaRequest(t, tc.filter)
			first.p.stop(first.request.SenderIP, "", first.request.AuditID)
			if c.g.State != "active" || c.activations != 1 {
				t.Fatal("not activated")
			}
			if _, ok := first.p.deps.Snap.Get().Directory.LookupEndpoint(c.g.MAC); ok {
				t.Fatal("temporary membership escaped into the directory")
			}
			// A short remaining interval must never restart the original 90s policy.
			c.g.ExpiresAt = time.Now().Add(34 * time.Second)
			c.g.RememberUntil = time.Now().Add(15 * time.Second)
			other.request.AuditID = "new"
			attrs := other.cwaRequest(t, tc.filter)
			seconds, err := strconv.Atoi(attrs["Session-Timeout"].(string))
			if err != nil || seconds <= 0 || seconds > 34 || other.commands != 0 || c.activations != 1 {
				t.Fatal(attrs)
			}
			c.g.RememberUntil = time.Now().Add(-time.Second)
			other.cwaRequest(t, tc.filter)
			other.request.AuditID = "expired"
			other.cwaRequest(t, "WEB")
			c.g.State = "revoked"
			other.request.AuditID = "new"
			if code, _ := other.p.radius(context.Background(), other.request, other.cfg.Devices[0]); code != 403 {
				t.Fatal("revoked grant authorized")
			}
			other.cwaRequest(t, "WEB")
		})
	}
}

func TestPortalGrantCWARejectsUnusableApprovals(t *testing.T) {
	c := &cwaCoordinator{}
	l := managedCWALab(t, c)
	l.p.reauth = func(string, string, string, string, string) error { return errors.New("failed") }
	if l.submitCWA(t, "password") == 303 || c.g.State != "revoked" {
		t.Fatal("CoA failure left a reusable device")
	}
	c.down = true
	if l.submitCWA(t, "password") == 303 {
		t.Fatal("approved when grant coordinator down")
	}
	c.down = false
	l = managedCWALab(t, c)
	if l.submitCWA(t, "password") != 303 {
		t.Fatal("failed to reapply")
	}
	l.cwaRequest(t, "staff")
	initial := c.g
	for _, change := range []func(*model.PortalGrant){
		func(g *model.PortalGrant) { g.Network = "other" },
		func(g *model.PortalGrant) { g.Portal = "other" },
		func(g *model.PortalGrant) { g.MAC = "00:11:22:33:44:66" },
		func(g *model.PortalGrant) { g.Version++ },
		func(g *model.PortalGrant) { g.EndpointGroup = "admin" },
		func(g *model.PortalGrant) { g.Actor = "bob"; g.Subject = "bob" },
		func(g *model.PortalGrant) { g.Source = "directory" },
		func(g *model.PortalGrant) { g.Policy = "other" },
		func(g *model.PortalGrant) { g.RememberUntil = time.Now().Add(-time.Minute) },
		func(g *model.PortalGrant) { g.ExpiresAt = time.Now().Add(-time.Minute) },
	} {
		c.g = initial
		change(&c.g)
		other := managedCWALab(t, c)
		other.cwaRequest(t, "WEB")
	}
}

func TestPortalGrantRegistrationDoesNotCarryForm(t *testing.T) {
	c := &cwaCoordinator{}
	l := managedCWALab(t, c)
	l.cfg.Portal.GuestRegistration = "self"
	l.cfg.Portal.SponsorGroup = ""
	l.cfg.Portal.RegistrationDeviceLimit = 2
	l.cfg.Portal.RegistrationCodeMinutes = 5
	l.cfg.Portal.RegistrationFields = model.PortalFieldSettings{"email": "required"}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	l.cwaRequest(t, "WEB")
	var candidate portalSession
	for _, s := range l.p.sessions {
		candidate = *s
	}
	candidate.registration = map[string]string{"email": "visitor@example.org"}
	if err := l.p.approve(context.Background(), candidate, "visitor@example.org", "self-register"); err == nil || c.g.ID != "" {
		t.Fatal("unverified registration accepted")
	}
	candidate.contactVerified = true
	if err := l.p.approve(context.Background(), candidate, "visitor@example.org", "self-register"); err != nil {
		t.Fatal(err)
	}
	if c.g.Actor != "guest:"+candidate.key.mac || len(c.g.Owner) != 64 || c.g.DeviceLimit != 2 {
		t.Fatalf("owner binding %+v", c.g)
	}
	l.cwaRequest(t, "guests")
	l.request.AuditID = "return"
	l.cwaRequest(t, "guests")
}
