package sidecar

import (
	"context"
	"net/url"
	"halocta/internal/model"
	"strings"
	"testing"
	"time"
)

func TestPortalGuestPassGateway(t *testing.T) {
	const grants = "/portal/api/gateways/branch/grants"
	const login = "method=guest-pass&username=visitor&password=correct"
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.GuestPass = true
	cfg.Teams, cfg.WeCom, cfg.Password, cfg.ExternalApproval = false, false, false, false
	cfg.SponsorGroup = ""
	cfg.EmailDomains = nil
	pass := model.PortalPass{Username: "visitor", Hash: l.cfg.Users[0].Hash, Minutes: 1, ExpiresAt: time.Now().Add(4 * time.Hour)}
	load := func(version int64, passes ...model.PortalPass) {
		t.Helper()
		l.cfg.Site = &model.SiteSettings{PortalPasses: passes}
		if err := l.p.deps.Snap.Load(version, l.cfg); err != nil {
			t.Fatal(err)
		}
	}
	load(3, pass)
	c := gatewayTestClient{t, l}
	path := c.start("198.51.100.112")
	token := strings.TrimPrefix(path, "/portal/")
	page := c.request("GET", path, "", "", 200)
	if !strings.Contains(page, "访客账号登录") || strings.Contains(page, "没有可用") || strings.Contains(page, "使用验证器") {
		t.Fatal("expected only the visitor sign-in form")
	}
	c.request("POST", path, "", "method=password&username=visitor&password=correct", 403)
	errPage := c.request("POST", path, "", login+"-wrong", 200)
	if !strings.Contains(errPage, "访客账号或密码不正确") || strings.Contains(errPage, "correct-wrong") {
		t.Fatal("invalid credentials or password echoed")
	}
	s, _ := l.p.lookup(token)
	c.request("POST", "/portal/"+s.scan, "", login, 403)
	c.request("POST", path, "", login, 303)
	s, ok := l.p.lookup(token)
	if !ok || s.state != "reauth" || s.actor != "visitor" || s.subject != "guest:"+s.key.mac || time.Until(s.expires) > time.Minute || time.Until(s.expires) < 58*time.Second {
		t.Fatal("expected guest access capped at one minute")
	}
	other := pass
	other.Username = "second"
	load(4, pass, other)
	if !strings.Contains(c.request("GET", grants, portalTestGatewayKey, "", 200), token) {
		t.Fatal("issuing another pass revoked an unrelated grant")
	}
	c.request("PUT", grants+"/"+token, portalTestGatewayKey, "", 204)
	if !strings.Contains(c.request("GET", path, "", "", 200), "本次连接剩余约 1 分钟") {
		t.Fatal("granted page did not show the effective duration")
	}
	load(5, other)
	if strings.Contains(c.request("GET", grants, portalTestGatewayKey, "", 200), token) {
		t.Fatal("withdrawn credential still grants access")
	}
	c.request("PUT", grants+"/"+token, portalTestGatewayKey, "", 409)
	// Reissuing a username must not revive the original session.
	pass.Hash = "new-salt"
	load(6, pass)
	if _, ok = l.p.lookup(token); ok {
		t.Fatal("reissued credential revived an old session")
	}
	pass.Hash = l.cfg.Users[0].Hash
	pass.ExpiresAt = time.Now().Add(-time.Minute)
	load(7, pass)
	path = c.start("198.51.100.112")
	if !strings.Contains(c.request("POST", path, "", login, 200), "账号已失效") {
		t.Fatal("accepted an expired credential")
	}
}

func TestPortalGuestPassLimits(t *testing.T) {
	for _, tc := range []struct {
		name, policy string
		expiry       time.Duration
		seconds      int
	}{
		{"longer than the default", "", 4 * time.Hour, 7200},
		{"policy overrides", "90", 4 * time.Hour, 90},
		{"expires first", "90", 45 * time.Second, 45},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := gatewayLab(t)
			l.cfg.Portal.GuestPass = true
			l.cfg.Policies[0].Outputs.Radius.SessionTimeout = tc.policy
			expiry := time.Now().Add(tc.expiry)
			l.cfg.Site = &model.SiteSettings{PortalPasses: []model.PortalPass{{Username: "visitor", Hash: l.cfg.Users[0].Hash, Minutes: 120, ExpiresAt: expiry}}}
			if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
				t.Fatal(err)
			}
			c := gatewayTestClient{t, l}
			path := c.start("198.51.100.112")
			page := c.request("GET", path, "", "", 200)
			for _, label := range []string{"申请访客接入", "访客账号登录", "使用站点账号登录", "使用邮箱验证码"} {
				if !strings.Contains(page, label) {
					t.Fatalf("missing option %s", label)
				}
			}
			c.request("POST", path, "", "method=guest-pass&username=visitor&password=correct", 303)
			s, ok := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
			want := time.Duration(tc.seconds) * time.Second
			if !ok || s.expires.After(expiry) || time.Until(s.expires) > want || time.Until(s.expires) < want-2*time.Second {
				t.Fatalf("access for %s, expected up to %s", time.Until(s.expires), want)
			}
		})
	}
}

func TestPortalGuestPassCWA(t *testing.T) {
	l := newPortalLab(t)
	l.cfg.Portal.GuestPass = true
	l.cfg.Site = &model.SiteSettings{PortalPasses: []model.PortalPass{{Username: "alice", Hash: l.cfg.Users[0].Hash, Minutes: 1, ExpiresAt: time.Now().Add(time.Hour)}}}
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	preauth := func() {
		t.Helper()
		code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
		if code != 200 || attrs["Filter-Id"] != "WEB" {
			t.Fatalf("expected preauth, got %v %v", code, attrs)
		}
	}
	preauth()
	var token string
	for _, s := range l.p.sessions {
		token = s.token
	}
	w := l.form(token, l.p.cfg.Origin, url.Values{"method": {"guest-pass"}, "username": {"alice"}, "password": {"correct"}})
	if w.Code != 303 || l.commands != 1 {
		t.Fatal("expected CoA for a valid visitor")
	}
	code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	if code != 200 || attrs["Filter-Id"] != "guests" || attrs["Session-Timeout"] != "60" {
		t.Fatalf("visitor must never inherit staff privileges, got %v %v", code, attrs)
	}
	l.cfg.Site = &model.SiteSettings{}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	preauth()
}
