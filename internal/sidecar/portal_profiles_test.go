package sidecar

import (
	"context"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestPortalNetworkAssignmentAndApprovalIsolation(t *testing.T) {
	lab := newSharedPortalLab(t, nil)
	source := gatewayLab(t)
	cfg := source.cfg
	cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Visitors", PortalPath: "visitors", SourceNetworks: []string{"198.51.100.0/25"},
		GuestRegistration: "approval", SponsorGroup: "reception", GuestGroup: "guests", Honeypot: true, Terms: "Guest terms",
		Appearance: &model.PortalPage{Brand: "Visitor campus", Primary: "#047654"},
	}}
	cfg.Users = append(cfg.Users, model.User{Username: "receptionist", Hash: cfg.Users[0].Hash, Groups: []string{"reception"}})
	p := lab.sites["global"]
	if err := p.deps.Snap.Load(3, cfg); err != nil {
		t.Fatal(err)
	}
	path := lab.start("global")
	token := strings.TrimPrefix(path, "/portal/")
	named := "/portal/visitors?ticket=" + token
	if loc := lab.request("GET", path, "", "", 302).Header.Get("Location"); loc != named {
		t.Fatal(loc)
	}
	lab.request("GET", "/portal/default?ticket="+token, "", "", 410)
	lab.request("GET", named+"&ticket="+token, "", "", 410)
	b, _ := io.ReadAll(lab.request("GET", named, "", "", 200).Body)
	if !strings.Contains(string(b), "Visitor campus") || !strings.Contains(string(b), "#047654") || strings.Contains(string(b), "站点账号登录") {
		t.Fatal("wrong portal or palette")
	}
	lab.request("POST", path, "", "method=password&username=alice&password=correct", 403)
	lab.request("POST", path, "", "method=request-approval", 403)
	const form = "method=request-sponsor&applicant=visitor"
	lab.request("POST", path, "", form, 400)
	lab.request("POST", path, "", form+"&accept_terms=yes&contact_website=spam", 400)
	lab.request("POST", path, "", form+"&accept_terms=yes", 303)
	s, _ := p.lookup(token)
	const inbox = "/portal/sponsors?site=global"
	for _, user := range []string{"alice", "receptionist"} {
		cookie := lab.request("POST", inbox, "", "action=login&username="+user+"&password=correct", 303).Cookies()[0]
		b, _ = io.ReadAll(lab.request("GET", inbox, "", "", 200, cookie).Body)
		if strings.Contains(string(b), s.scan) != (user == "receptionist") {
			t.Fatalf("wrong scope for %s", user)
		}
		if user == "alice" {
			lab.request("POST", inbox, "", "action=deny&request="+s.scan, 200, cookie)
		}
		lab.request("POST", inbox, "", "action=approve&request="+s.scan, 200, cookie)
		updated, _ := p.lookup(token)
		if (updated.state == "reauth") != (user == "receptionist") {
			t.Fatal(updated.state)
		}
	}
}

func TestPortalProfilePolicyLimitsAndRegistration(t *testing.T) {
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.Portals = []model.PortalSettings{
		{PortalName: "Training", PortalPath: "training", SourceNetworks: []string{"198.51.100.0/25"}, GuestGroup: "guests", SignupMinutes: 15, PortalLimit: 1, AccessPolicy: "guest internet", RateLimit: 2},
		{PortalName: "Conference", PortalPath: "conference", SourceNetworks: []string{"198.51.100.128/25"}, GuestGroup: "guests", SignupMinutes: 15, GuestRegistration: "self", AccessPolicy: "other"},
	}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	const login = "&username=visitor&password=temporary-test-password"
	path := c.start("198.51.100.80")
	c.request("POST", path, "", "method=signup"+login, 303)
	s, ok := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
	if !ok || s.subject != "guest:"+s.key.mac || time.Until(s.expires) > time.Minute || s.signupExpiry.Before(s.expires) {
		t.Fatal("registration not limited")
	}
	other := c.start("198.51.100.180")
	if !strings.Contains(c.request("POST", other, "", "method=signup-login"+login, 200), "未能注册或登录") {
		t.Fatal("signup crossed profiles")
	}
	if !strings.Contains(c.request("POST", other, "", "method=self-register&applicant=test", 200), "未允许") {
		t.Fatal("wrong allow policy applied")
	}
	next := c.start("198.51.100.81")
	c.request("POST", next, "", "method=signup-login"+login+"bad", 200)
	c.request("POST", next, "", "method=signup-login"+login, 303)
	blocked := c.start("198.51.100.82")
	for i := 0; i < 2; i++ {
		c.request("POST", blocked, "", "method=signup-login&username=nobody", 200)
	}
	c.request("POST", blocked, "", "method=signup-login"+login, 429)
	cfg.Portals[0].Disabled = true
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	c.request("GET", "/portal/training", "", "", 404)
	c.request("POST", "/portal/api/gateways/branch/sessions", portalTestGatewayKey, guestRequest, 403)
	if _, ok := l.p.lookup(s.token); ok {
		t.Fatal("disabled portal left an active grant")
	}
}

func TestPortalDisabledCWADoesNotFallBack(t *testing.T) {
	l := newPortalLab(t)
	l.cfg.Portal.Portals = []model.PortalSettings{{PortalName: "Closed", PortalPath: "closed", PortalDevices: []string{"switch"}, Disabled: true, Password: true}}
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if code, _ := l.p.radius(context.Background(), l.request, l.cfg.Devices[0]); code != 403 {
			t.Fatal("disabled device portal used the default")
		}
	}
}

func TestPortalCWABindsSSIDToTicket(t *testing.T) {
	l := newPortalLab(t)
	l.cfg.Portal.Portals = []model.PortalSettings{
		{PortalName: "Staff", PortalPath: "staff", PortalDevices: []string{"switch"}, Password: true},
		{PortalName: "Visitors", PortalPath: "visitors", PortalDevices: []string{"switch"}, PortalSSID: "Guest WiFi", GuestRegistration: "approval", GuestGroup: "visitors", SponsorGroup: "staff"},
	}
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	request := l.request
	connect := func(ssid, profile string) string {
		t.Helper()
		request.SSIDHex = hex.EncodeToString([]byte(ssid))
		code, attrs := l.p.radius(context.Background(), request, l.cfg.Devices[0])
		pair, ok := attrs["Cisco-AVPair"].(restReplyValues)
		if code != 200 || !ok || len(pair.Values) != 2 {
			t.Fatal(code, attrs)
		}
		prefix := "url-redirect=" + l.p.cfg.Origin + "/portal/" + profile + "?ticket="
		ticket, ok := strings.CutPrefix(pair.Values[1], prefix)
		if !ok || ticket == "" {
			t.Fatalf("wrong portal for SSID %q: %v", ssid, pair.Values)
		}
		return ticket
	}
	first := connect("Guest WiFi", "visitors")
	if next := connect("Guest WiFi", "visitors"); next != first {
		t.Fatal("repeated redirect lost the same session")
	}
	second := connect("Office", "staff")
	if _, ok := l.p.lookup(first); ok || first == second {
		t.Fatal("previous SSID retained a usable ticket")
	}
}
