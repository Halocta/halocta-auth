package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

func guestRows(t *testing.T, p *Portal, count int) []model.GuestSession {
	t.Helper()
	report := p.GuestSessions()
	if report.Version != p.deps.Snap.Get().Version || report.Sessions == nil || len(report.Sessions) != count || report.Truncated {
		t.Fatalf("expected %d applied registrations, got %+v", count, report)
	}
	return report.Sessions
}

func withoutGuestData(t *testing.T, value any, private ...string) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range private {
		if strings.Contains(string(raw), field) {
			t.Fatalf("%T contains a private value", value)
		}
	}
}

func TestGuestSessionsGatewayApproval(t *testing.T) {
	l, c, _ := approvalOnlyLab(t)
	l.cfg.Portal.GuestRegistration = "approval"
	l.cfg.Portal.RegistrationFields = model.PortalFieldSettings{"company": "optional", "phone": "optional", "email": "optional"}
	p := l.p
	if err := p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	const form = "method=request-sponsor&applicant=Ada&company=VisitorCo&phone=5551234&contact_email=ada@example.org&purpose=PrivateMeeting"
	for i, decision := range []string{"deny", "approve"} {
		path := c.start("198.51.100." + strconv.Itoa(111+i))
		s, _ := p.lookup(strings.TrimPrefix(path, "/portal/"))
		c.request("POST", path, "", form, 303)
		guestRows(t, p, 0)
		c.request("POST", "/portal/"+s.scan, "", "method=sponsor&decision="+decision+"&username=alice&password=correct", 303)
		guestRows(t, p, 0)
		if decision == "deny" {
			c.request("PUT", gatewayGrantAPI+"/"+s.token, portalTestGatewayKey, "", 409)
			guestRows(t, p, 0)
			continue
		}
		auth, event := captureAccess[model.AuthEvent](t)
		p.deps.AuthLog = auth
		before := time.Now()
		ack := gatewayGrantAPI + "/" + s.token
		c.request("PUT", ack, portalTestGatewayKey, "", 204)
		row := guestRows(t, p, 1)[0]
		if row.Portal != "default" || row.Source != "gateway" || row.Method != "sponsor" ||
			row.Approver != "alice" || row.Visitor != "Ada" || row.Company != "VisitorCo" ||
			row.NAS != "192.0.2.254" || row.IP != "198.51.100.112" || row.MAC != s.key.mac ||
			row.Device != "Visitor gateway" || row.Policy != "guest internet" || row.EndpointGroup != "" ||
			row.RememberUntil != nil || row.Resumed || row.StartedAt.Before(before) || row.ExpiresAt.After(before.Add(90*time.Second)) {
			t.Fatalf("incorrect applied guest: %+v", row)
		}
		live, _ := p.lookup(s.token)
		if live.registration != nil || live.applicant != "" || live.purpose != "" {
			t.Fatal("applied session retained the original application")
		}
		withoutGuestData(t, row, "5551234", "ada@example.org", "PrivateMeeting", s.token, s.scan, "correct")
		withoutGuestData(t, event(), "Ada", "VisitorCo", "5551234", "ada@example.org", "PrivateMeeting")
		c.request("PUT", ack, portalTestGatewayKey, "", 204)
		if again := guestRows(t, p, 1)[0]; again != row {
			t.Fatal("a repeated gateway acknowledgement changed the registration")
		}
		p.mu.Lock()
		p.tokens[s.token].expires = time.Now().Add(-time.Second)
		p.mu.Unlock()
		guestRows(t, p, 0)
		if p.tokens[s.token].guest != (guestRegistration{}) {
			t.Fatal("expired display data was retained")
		}
	}
}

func TestGuestSessionsRememberedGateway(t *testing.T) {
	c, db := managedGatewayLab(t)
	l, p := c.l, c.l.p
	cfg := l.cfg.Portal
	cfg.GuestRegistration = "self"
	cfg.SponsorGroup = ""
	cfg.RegistrationFields = model.PortalFieldSettings{"company": "optional", "email": "optional", "name": "optional"}
	cfg.DeviceAccess["registration"] = cfg.DeviceAccess["password"]
	if err := p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	auth, event := captureAccess[model.AuthEvent](t)
	p.deps.AuthLog = auth
	path := c.start("198.51.100.40")
	c.request("POST", path, "", "method=self-register&applicant=Alex&company=VisitorCo&contact_email=alex@example.org", 303)
	guestRows(t, p, 0)
	withoutGuestData(t, db.grant, "Alex", "VisitorCo", "alex@example.org")
	ack := func(path string) {
		c.request("PUT", gatewayGrantAPI+"/"+strings.TrimPrefix(path, "/portal/"), portalTestGatewayKey, "", 204)
	}
	ack(path)
	first := guestRows(t, p, 1)[0]
	if first.Method != "self-register" || first.Visitor != "Alex" || first.Company != "VisitorCo" || first.Approver != "" ||
		first.EndpointGroup != "visitor-devices" || first.Resumed || first.RememberUntil == nil || !first.RememberUntil.Equal(db.grant.RememberUntil) {
		t.Fatalf("wrong initial registration: %+v", first)
	}
	withoutGuestData(t, event(), "Alex", "VisitorCo", "alex@example.org")
	// A different DHCP address for the same MAC can resume a grant, but it
	// must never inherit a name from the first session, even on this node.
	next := c.start("198.51.100.41")
	guestRows(t, p, 1)
	ack(next)
	resumed := guestRows(t, p, 2)[0]
	if !resumed.Resumed || resumed.IP != "198.51.100.41" || resumed.Visitor != "" || resumed.Company != "" ||
		resumed.RememberUntil == nil || !resumed.RememberUntil.Equal(*first.RememberUntil) || db.activations != 1 {
		t.Fatalf("wrong resumed registration: %+v", resumed)
	}
	db.grant.State = "revoked"
	gatewayRecords(t, c)
	guestRows(t, p, 0)

	anonymous := c.start("198.51.100.42")
	c.request("POST", anonymous, "", "method=self-register&contact_email=other@example.org", 303)
	ack(anonymous)
	if row := guestRows(t, p, 1)[0]; row.Resumed || row.Visitor != "" {
		t.Fatal("contact data or a fallback label appeared as a name")
	}
}

func TestGuestSessionsCWA(t *testing.T) {
	db := &cwaCoordinator{}
	l := managedCWALab(t, db)
	p := l.p
	l.cfg.Portal.Portals = []model.PortalSettings{{
		PortalPath: "visit", PortalName: "Visit", PortalDevices: []string{"switch"}, PortalSSID: "Guest WiFi",
		GuestRegistration: "approval", GuestGroup: "guests", SponsorGroup: "staff",
		RegistrationFields: model.PortalFieldSettings{"company": "optional"},
		DeviceAccess:       map[string]model.PortalDeviceAccess{"registration": l.cfg.Portal.DeviceAccess["registration"]},
	}}
	if err := p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	l.request.SSIDHex = hex.EncodeToString([]byte("Guest WiFi"))
	l.cwaRequest(t, "WEB")
	var pending *portalSession
	for _, s := range p.sessions {
		if s.key.audit == l.request.AuditID {
			pending = s
		}
	}
	if pending == nil {
		t.Fatal("missing CWA ticket")
	}
	apply := url.Values{"method": {"request-sponsor"}, "applicant": {"Taylor"}, "company": {"VisitorCo"}}
	review := url.Values{"method": {"sponsor"}, "username": {"alice"}, "password": {"correct"}, "decision": {"approve"}}
	if l.form(pending.token, p.cfg.Origin, apply).Code != 303 || l.form(pending.scan, p.cfg.Origin, review).Code != 303 {
		t.Fatal("could not approve guest registration")
	}
	guestRows(t, p, 0)
	withoutGuestData(t, db.g, "Taylor", "VisitorCo")
	before := time.Now()
	l.cwaRequest(t, "guests")
	first := guestRows(t, p, 1)[0]
	if first.Portal != "visit" || first.SSID != "Guest WiFi" || first.Source != "cwa" || first.NAS != "192.0.2.1" ||
		first.Visitor != "Taylor" || first.Company != "VisitorCo" || first.Approver != "alice" || first.Policy != "guests" ||
		first.IP != "" || first.Method != "sponsor" || first.EndpointGroup != "approved" || first.Resumed || first.StartedAt.Before(before) {
		t.Fatalf("unexpected CWA registration: %+v", first)
	}
	l.cwaRequest(t, "guests")
	if again := guestRows(t, p, 1)[0]; again.StartedAt != first.StartedAt || again.ExpiresAt != first.ExpiresAt {
		t.Fatal("repeated CWA request renewed the observation")
	}
	invalid := *pending
	invalid.key.mac = "00:00:00:00:00:00"
	p.sessions[invalid.key] = &invalid
	if report := p.GuestSessions(); !report.Truncated || len(report.Sessions) != 1 || report.Sessions[0].MAC != first.MAC {
		t.Fatal("an invalid CWA observation was not isolated")
	}
	p.stop(l.request.SenderIP, "", l.request.AuditID)
	guestRows(t, p, 0)
	l.request.AuditID = "reconnect"
	l.cwaRequest(t, "guests")
	if row := guestRows(t, p, 1)[0]; !row.Resumed || row.Visitor != "" || row.Company != "" || row.Approver != "alice" {
		t.Fatalf("unexpected remembered CWA registration: %+v", row)
	}
	if err := p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	guestRows(t, p, 0)
}

func TestGuestSessionsBounded(t *testing.T) {
	l := newPortalLab(t)
	if l.submitCWA(t, "password") != 303 {
		t.Fatal("password sign-in failed")
	}
	l.cwaRequest(t, "staff")
	guestRows(t, l.p, 0)
	l.p.mu.Lock()
	for i := range 4097 {
		s := *l.p.tokens[l.token]
		s.method, s.key.audit = "self-register", strconv.Itoa(i)
		l.p.sessions[s.key] = &s
	}
	l.p.mu.Unlock()
	if report := l.p.GuestSessions(); !report.Truncated || len(report.Sessions) != 4096 {
		t.Fatalf("over-limit snapshot reported %d registrations", len(report.Sessions))
	}
}
