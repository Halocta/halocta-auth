package sidecar

import (
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"halocta/internal/model"
)

func TestPortalDeadlineGateway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := gatewayLab(t)
		deadline := time.Now().Add(45 * time.Second)
		profile := model.PortalSettings{
			PortalName: "Training", PortalPath: "training", SourceNetworks: []string{"198.51.100.128/25"},
			AccessUntil: &deadline, GuestGroup: "guests", GuestRegistration: "approval", SponsorUsers: []string{"alice"},
			ExternalApproval: true, SignupMinutes: 10080, Password: true,
		}
		l.cfg.Portal.Portals = []model.PortalSettings{profile}
		if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
			t.Fatal(err)
		}
		c := gatewayTestClient{t, l}
		const guest = "method=password&username=bob&password=correct"
		const submit = "method=request-sponsor&applicant=Visitor"
		const approve = "method=sponsor&decision=approve&username=alice&password=correct"
		const grants = "/portal/api/gateways/branch/grants"
		parent := c.start("198.51.100.60")
		c.request("POST", parent, "", guest, 303)
		parentID := strings.TrimPrefix(parent, "/portal/")
		allowed := c.start("198.51.100.150")
		request := c.start("198.51.100.151")
		signup := c.start("198.51.100.152")
		external := c.start("198.51.100.153")
		c.request("POST", request, "", submit, 303)
		c.request("POST", external, "", "method=request-approval", 303)
		ids := c.approvals()
		pending, ok := l.p.lookup(strings.TrimPrefix(request, "/portal/"))
		if !ok || !pending.expires.Equal(deadline) || len(ids) != 1 {
			t.Fatal("registration and approval tickets must end with the event")
		}
		time.Sleep(15 * time.Second)
		c.request("POST", allowed, "", guest, 303)
		active, ok := l.p.lookup(strings.TrimPrefix(allowed, "/portal/"))
		if !ok || !active.expires.Equal(deadline) {
			t.Fatal("grant exceeded event deadline")
		}
		c.request("PUT", grants+"/"+active.token, portalTestGatewayKey, "", 204)
		time.Sleep(30 * time.Second)
		c.request("POST", "/portal/"+pending.scan, "", approve, 410)
		c.request("POST", signup, "", "method=signup&username=late&password=temporary-test-password", 410)
		c.request("POST", signup, "", submit, 410)
		if len(l.p.signups) != 0 || len(c.approvals()) != 0 {
			t.Fatal("expired registration or approval still active")
		}
		c.request("PUT", "/portal/api/approvals/"+ids[0], portalTestApprovalKey, `{"decision":"approve","approver":"alice"}`, 404)
		c.request("POST", "/portal/api/gateways/branch/sessions", portalTestGatewayKey, `{"ip":"198.51.100.150","mac":"02:01:02:03:04:05"}`, 403)
		c.request("PUT", grants+"/"+active.token, portalTestGatewayKey, "", 409)
		if body := c.request("GET", grants, portalTestGatewayKey, "", 200); strings.Contains(body, active.token) || !strings.Contains(body, parentID) {
			t.Fatal("expiry must remove only the selected portal's grant")
		}
		if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
			t.Fatalf("expired configuration must remain loadable: %v", err)
		}
		l.cfg.Portal.Portals[0].AccessUntil = nil
		if err := l.p.deps.Snap.Load(5, l.cfg); err != nil {
			t.Fatal(err)
		}
		if next := c.start("198.51.100.150"); next == allowed {
			t.Fatal("reopening the event revived its old grant")
		}
		if _, ok := l.p.lookup(parentID); !ok {
			t.Fatal("reopening one portal disrupted another")
		}
	})
}

func TestPortalDeadlineCWA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newPortalLab(t)
		deadline := time.Now().Add(40 * time.Second)
		l.cfg.Portal.AccessUntil = &deadline
		if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
			t.Fatal(err)
		}
		request := func(status int, filter, timeout string) string {
			t.Helper()
			code, attrs := l.p.radius(t.Context(), l.request, l.cfg.Devices[0])
			if code != status || (status == 200 && (attrs["Filter-Id"] != filter || attrs["Session-Timeout"] != timeout)) {
				t.Fatalf("RADIUS response %d %v, expected %d %q %q", code, attrs, status, filter, timeout)
			}
			if filter != "WEB" {
				return ""
			}
			return strings.TrimPrefix(attrs["Cisco-AVPair"].(restReplyValues).Values[1], "url-redirect="+l.p.cfg.Origin+"/portal/")
		}
		ticket := request(200, "WEB", "40")
		time.Sleep(10 * time.Second)
		if w := l.form(ticket, l.p.cfg.Origin, url.Values{"method": {"password"}, "username": {"alice"}, "password": {"correct"}}); w.Code != 303 {
			t.Fatal(w.Code)
		}
		time.Sleep(5 * time.Second)
		request(200, "staff", "25")
		time.Sleep(25 * time.Second)
		request(403, "", "")
		if _, ok := l.p.lookup(ticket); ok {
			t.Fatal("ticket still usable after the event")
		}
	})
}

func TestCWARetriesRespectOriginalTicketAndGrantDeadlines(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newPortalLab(t)
		check := func(filter, seconds string) string {
			t.Helper()
			reply := l.cwaRequest(t, filter)
			if reply["Session-Timeout"] != seconds {
				t.Errorf("expected %s seconds for %s, got %v", seconds, filter, reply["Session-Timeout"])
			}
			if filter != "WEB" {
				return ""
			}
			return strings.TrimPrefix(reply["Cisco-AVPair"].(restReplyValues).Values[1], "url-redirect="+l.p.cfg.Origin+"/portal/")
		}
		first := check("WEB", "300")
		time.Sleep(4 * time.Minute)
		if check("WEB", "60") != first {
			t.Fatal("retry created a new ticket")
		}
		time.Sleep(time.Minute)
		next := check("WEB", "300")
		if first == next {
			t.Fatal("expired ticket reused")
		}
		if w := l.form(next, l.p.cfg.Origin, url.Values{"method": {"password"}, "username": {"alice"}, "password": {"correct"}}); w.Code != 303 {
			t.Fatal(w.Code)
		}
		check("staff", "90")
		time.Sleep(55 * time.Second)
		check("staff", "35")
		time.Sleep(35 * time.Second)
		if check("WEB", "300") == next {
			t.Fatal("expired grant reused")
		}
	})
}

func TestPortalDeadlineEditDoesNotReviveGuestAccess(t *testing.T) {
	l := gatewayLab(t)
	l.cfg.Portal.Portals = []model.PortalSettings{{PortalName: "Training", PortalPath: "training", SourceNetworks: []string{"198.51.100.128/25"}, Password: true}}
	load := func(version int64, cutoff *time.Time) {
		t.Helper()
		l.cfg.Portal.Portals[0].AccessUntil = cutoff
		if err := l.p.deps.Snap.Load(version, l.cfg); err != nil {
			t.Fatal(err)
		}
	}
	load(3, nil)
	c := gatewayTestClient{t, l}
	first, other := c.start("198.51.100.150"), c.start("198.51.100.12")
	c.request("POST", first, "", "method=password&username=bob&password=correct", 303)
	past := time.Now().Add(-time.Minute)
	load(4, &past)
	load(5, nil)
	if _, ok := l.p.lookup(strings.TrimPrefix(first, "/portal/")); ok {
		t.Fatal("the old grant survived closing and reopening the event")
	}
	if _, ok := l.p.lookup(strings.TrimPrefix(other, "/portal/")); !ok {
		t.Fatal("changing a different portal's cutoff invalidated the default ticket")
	}
}
