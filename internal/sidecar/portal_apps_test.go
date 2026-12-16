package sidecar

import (
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"halocta/internal/model"
)

const (
	westAppScope = "11111111111111111111111111111111"
	eastAppScope = "22222222222222222222222222222222"
)

func portalAppsLab(t *testing.T) *portalLab {
	t.Helper()
	l := gatewayLab(t)
	profile := func(name, scope, network string) model.PortalSettings {
		return model.PortalSettings{PortalPath: name, PortalName: name, AppScope: scope,
			SourceNetworks: []string{network}, GuestGroup: "guests", WeChat: true, WeCom: true, WeComLogin: true, Teams: true}
	}
	l.cfg.Portal.Portals = []model.PortalSettings{
		profile("west", westAppScope, "198.51.100.0/26"),
		profile("east", eastAppScope, "198.51.100.64/26"),
		profile("unconfigured", "33333333333333333333333333333333", "198.51.100.128/26"),
		profile("legacy", "", "198.51.100.192/26"),
	}
	const westTenant = "00000000-0000-4000-8000-000000000011"
	const eastTenant = "00000000-0000-4000-8000-000000000022"
	l.cfg.Site = &model.SiteSettings{PortalApps: map[string]model.PortalApp{
		"wechat":                 {ClientID: testWeChatApp, Secret: "site-secret"},
		"wecom":                  {Organization: "wwShared", ClientID: "3", Secret: "shared-secret"},
		westAppScope + ":wechat": {ClientID: "wx1111222233334444", Secret: "west-secret"},
		eastAppScope + ":wechat": {ClientID: "wx5555666677778888", Secret: "east-secret"},
		westAppScope + ":wecom":  {Organization: "wwWest", ClientID: "1", Secret: "west-company"},
		eastAppScope + ":wecom":  {Organization: "wwEast", ClientID: "2", Secret: "east-company"},
		westAppScope + ":teams":  {Organization: westTenant, ClientID: "00000000-0000-4000-8000-000000000111", Secret: "west-teams"},
		eastAppScope + ":teams":  {Organization: eastTenant, ClientID: "00000000-0000-4000-8000-000000000222", Secret: "east-teams"},
	}}
	l.p.cfg.Approvers = []string{"wecom:wwWest:employee", "entra:" + eastTenant + ":" + testPortalObject}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	return l
}

func TestPortalApplicationsSameHost(t *testing.T) {
	l := portalAppsLab(t)
	g := gatewayTestClient{t, l}
	c := portalOriginClient{t, l.p.handler()}
	origin := l.p.cfg.Origin
	paths := map[string]string{westAppScope: g.start("198.51.100.11"), eastAppScope: g.start("198.51.100.81")}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	exchanges := 0
	http.DefaultTransport = portalTransport(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		app := l.cfg.Site.PortalApps[q.Get("code")+":wechat"]
		if r.URL.Host != "api.weixin.qq.com" || app.ClientID == "" || q.Get("appid") != app.ClientID || q.Get("secret") != app.Secret {
			return nil, fmt.Errorf("incorrect scoped WeChat exchange")
		}
		exchanges++
		return portalJSON(map[string]string{"access_token": "token", "openid": "same-openid"}), nil
	})
	actors := map[string]bool{}
	for scope, path := range paths {
		other := westAppScope
		if scope == westAppScope {
			other = eastAppScope
		}
		start := c.request("POST", origin+path, origin, "method=wechat&portal="+other, 303).Result()
		loc, err := start.Location()
		if err != nil || loc.Query().Get("appid") != l.cfg.Site.PortalApps[scope+":wechat"].ClientID {
			t.Fatal("wrong authorization application")
		}
		cookie := start.Cookies()[0]
		callback := origin + "/portal/callback?state=" + loc.Query().Get("state") + "&code=" + scope + "&portal=" + other
		c.request("GET", callback, "", "", 200, cookie)
		var confirm string
		for id, f := range l.p.flows {
			if "/portal/"+f.token == path && f.actor != "" {
				confirm = "method=confirm&confirmation=" + id
			}
		}
		if confirm == "" {
			t.Fatal("missing confirmation")
		}
		if len(actors) == 0 {
			c.request("POST", origin+paths[other], origin, confirm, 200, cookie)
		}
		c.request("POST", origin+path, origin, confirm, 303, cookie)
		s, _ := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
		if s.state != "reauth" || actors[s.actor] || !strings.HasPrefix(s.actor, "wechat:") {
			t.Fatal("authorization or OpenID crossed application boundaries")
		}
		actors[s.actor] = true
	}
	path := g.start("198.51.100.20")
	start := c.request("POST", origin+path, origin, "method=wechat", 303).Result()
	loc, _ := start.Location()
	apps := maps.Clone(l.cfg.Site.PortalApps)
	delete(apps, westAppScope+":wechat")
	l.cfg.Site = &model.SiteSettings{PortalApps: apps}
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	c.request("GET", origin+"/portal/callback?state="+loc.Query().Get("state")+"&code="+westAppScope, "", "", 410, start.Cookies()[0])
	c.request("POST", origin+g.start("198.51.100.20"), origin, "method=wechat", 403)
	if exchanges != 2 {
		t.Fatal("removed credential used on stale callback")
	}
}

func TestPortalApplicationsApproversAndLegacyFallback(t *testing.T) {
	l := portalAppsLab(t)
	g := gatewayTestClient{t, l}
	c := portalOriginClient{t, l.p.handler()}
	origin := l.p.cfg.Origin
	empty := g.start("198.51.100.151")
	s, _ := l.p.lookup(strings.TrimPrefix(empty, "/portal/"))
	for _, method := range []string{"wechat", "wecom-login", "teams", "wecom"} {
		path := empty
		if method == "teams" || method == "wecom" {
			path = "/portal/" + s.scan
		}
		c.request("POST", origin+path, origin, "method="+method, 403)
	}
	legacy := g.start("198.51.100.220")
	for method, id := range map[string]string{"wechat": testWeChatApp, "wecom-login": "wwShared"} {
		loc, err := c.request("POST", origin+legacy, origin, "method="+method, 303).Result().Location()
		if err != nil || loc.Query().Get("appid") != id {
			t.Fatal("legacy profile lost site credentials")
		}
	}
	for _, tc := range []struct{ ip, scope, allowed, denied string }{
		{"198.51.100.21", westAppScope, "wecom", "teams"},
		{"198.51.100.82", eastAppScope, "teams", "wecom"},
	} {
		path := g.start(tc.ip)
		s, _ := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
		scan := origin + "/portal/" + s.scan
		c.request("POST", scan, origin, "method="+tc.denied, 403)
		for _, method := range []string{tc.allowed, "wecom-login"} {
			target := scan
			if method == "wecom-login" {
				target = origin + path
			}
			loc, err := url.Parse(c.request("POST", target, origin, "method="+method, 303).Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			app := l.cfg.Site.PortalApps[tc.scope+":"+strings.TrimSuffix(method, "-login")]
			if method == "teams" {
				if loc.Query().Get("client_id") != app.ClientID || !strings.Contains(loc.Path, app.Organization) {
					t.Fatal("wrong scoped Entra client")
				}
			} else if loc.Query().Get("appid") != app.Organization || loc.Query().Get("agentid") != app.ClientID {
				t.Fatal("wrong scoped WeCom client")
			}
		}
	}
}
