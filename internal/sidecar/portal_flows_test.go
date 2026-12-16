package sidecar

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestPortalSponsoredPassOnly(t *testing.T) {
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.GuestRegistration, cfg.SponsoredPass = "off", true
	cfg.Password, cfg.Teams, cfg.WeCom, cfg.ExternalApproval = false, false, false, false
	cfg.EmailDomains = nil
	l.cfg.Site = &model.SiteSettings{PortalPasses: []model.PortalPass{{
		Username: "visitor", Hash: l.cfg.Users[0].Hash, Minutes: 1, ExpiresAt: time.Now().Add(time.Hour),
	}}}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	const grants = "/portal/api/gateways/branch/grants"
	const approve = "method=sponsor&decision=approve&username=alice&password=correct"
	const login = "method=guest-pass&username=visitor&password=correct"
	path := c.start("198.51.100.80")
	token := strings.TrimPrefix(path, "/portal/")
	s, _ := l.p.lookup(token)
	scan := "/portal/" + s.scan
	page := c.request("GET", path, "", "", 200)
	if !strings.Contains(page, "验证账号并提交审批") || strings.Contains(page, "提交访客申请") {
		t.Fatal("expected pre-issued accounts only")
	}
	c.request("GET", path+"/approval", "", "", 403)
	c.request("GET", path+"/qr", "", "", 404)
	c.request("POST", scan, "", approve, 403)
	c.request("POST", path, "", "method=request-sponsor&applicant=fake", 403)
	c.request("POST", path, "", login+"-wrong", 200)
	if len(l.p.sponsorRequests(s.version, map[string]bool{"": true})) != 0 {
		t.Fatal("bad password created an approval request")
	}
	c.request("POST", path, "", login+"&applicant=someone", 303)
	if page = c.request("GET", path, "", "", 200); !strings.Contains(page, "申请已提交") || strings.Contains(page, "验证账号并提交审批") {
		t.Fatal("login did not enter approval")
	}
	c.request("GET", path+"/qr", "", "", 200)
	if !strings.Contains(c.request("GET", scan, "", "", 200), "预发账号已核验") {
		t.Fatal("scan must identify the verified account")
	}
	c.request("POST", path, "", login, 403)
	c.request("POST", scan, "", strings.Replace(approve, "alice", "bob", 1), 200)
	reqs := l.p.sponsorRequests(s.version, map[string]bool{"": true})
	if len(reqs) != 1 || !reqs[0].VerifiedPass || reqs[0].Applicant != "visitor" || reqs[0].ID != s.scan ||
		strings.Contains(c.request("GET", grants, portalTestGatewayKey, "", 200), token) {
		t.Fatal("access or incorrect applicant before approval")
	}
	c.request("POST", scan, "", approve, 303)
	s, ok := l.p.lookup(token)
	if !ok || s.actor != "alice" || s.pass.username != "visitor" || s.subject != "guest:"+s.key.mac ||
		time.Until(s.expires) > time.Minute || !strings.Contains(c.request("GET", grants, portalTestGatewayKey, "", 200), token) {
		t.Fatal("approval did not preserve the visitor's account and limit")
	}
	c.request("PUT", grants+"/"+token, portalTestGatewayKey, "", 204)
	if len(l.p.GuestSessions().Sessions) != 0 {
		t.Fatal("a sponsored legacy credential is not a visitor registration")
	}
	pending := c.start("198.51.100.81")
	c.request("POST", pending, "", login, 303)
	if len(l.p.sponsorRequests(s.version, map[string]bool{"": true})) != 1 {
		t.Fatal("new visitor was not queued")
	}
	l.cfg.Site = &model.SiteSettings{}
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	if len(l.p.sponsorRequests(s.version, map[string]bool{"": true})) != 0 || strings.Contains(c.request("GET", grants, portalTestGatewayKey, "", 200), token) {
		t.Fatal("revoked visitor remained in approvals or grants")
	}
	c.request("GET", pending, "", "", 410)
}

func TestPortalSelfRegistrationGuestPolicy(t *testing.T) {
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.GuestRegistration, cfg.GuestMinutes, cfg.SponsorGroup = "self", 1, ""
	cfg.Password, cfg.Teams, cfg.WeCom, cfg.ExternalApproval = false, false, false, false
	cfg.EmailDomains = nil
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	path := c.start("198.51.100.80")
	token := strings.TrimPrefix(path, "/portal/")
	s, _ := l.p.lookup(token)
	const form = "method=self-register&applicant="
	c.request("POST", path, "", form+"%20", 200)
	c.request("POST", path, "", form+"test%0Abad", 200)
	c.request("POST", "/portal/"+s.scan, "", form+"alice", 403)
	c.request("POST", path, "", "method=byod&username=alice&password=correct&confirm_device=yes", 403)
	c.request("POST", path, "", form+"alice&mac=00:11:22:33:44:55", 303)
	s, ok := l.p.lookup(token)
	if !ok || s.state != "reauth" || s.method != "self-register" || s.subject != "guest:02:01:02:03:04:05" ||
		time.Until(s.expires) > time.Minute || !strings.Contains(s.auditDetail(), "self_reported=") {
		t.Fatalf("self-reported name must not grant employee access: %q %q", s.subject, s.method)
	}
}

func TestPortalBYODRequiresEligibleEmployeeAndCurrentDevice(t *testing.T) {
	l := newPortalLab(t)
	cfg := l.cfg.Portal
	cfg.BYODGroup, cfg.BYODMinutes, cfg.Password = "staff", 1, false
	cfg.Teams, cfg.WeCom, cfg.SponsorGroup, cfg.EmailDomains = false, false, "", nil
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	if code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0]); code != 200 || attrs["Filter-Id"] != "WEB" {
		t.Fatal(code, attrs)
	}
	for _, s := range l.p.sessions {
		l.token, l.scan = s.token, s.scan
	}
	v := url.Values{"method": {"byod"}, "username": {"alice"}, "password": {"correct"}, "mac": {"02:01:02:03:04:05"}}
	submit := func(ticket string, status int) {
		t.Helper()
		if w := l.form(ticket, l.p.cfg.Origin, v); w.Code != status {
			t.Fatalf("BYOD returned %d, want %d", w.Code, status)
		}
	}
	submit(l.token, 200)
	v.Set("confirm_device", "yes")
	submit(l.scan, 403)
	v.Set("method", "password")
	submit(l.token, 403)
	v.Set("method", "byod")
	v.Set("username", "bob")
	submit(l.token, 200)
	if l.commands != 0 {
		t.Fatal("ineligible employee or unconfirmed device triggered CoA")
	}
	v.Set("username", "alice")
	submit(l.token, 303)
	code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	s, ok := l.p.lookup(l.token)
	if l.commands != 1 || code != 200 || attrs["Filter-Id"] != "staff" || attrs["Session-Timeout"] != "60" ||
		!ok || s.subject != "alice" || s.key.mac != "00:11:22:33:44:55" || s.method != "byod" {
		t.Fatalf("BYOD lost employee identity, session limit or network MAC: %d %v %s %s", code, attrs, s.subject, s.key.mac)
	}
}
