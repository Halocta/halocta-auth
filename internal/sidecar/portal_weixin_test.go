package sidecar

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"halocta/internal/model"
)

const testWeChatApp = "wx0123456789abcdef"

func TestPortalWeixinDirectSignIn(t *testing.T) {
	lab := newSharedPortalLab(t, nil)
	cfg := gatewayLab(t).cfg
	cfg.Portal.WeCom, cfg.Portal.WeComLogin, cfg.Portal.WeChat = false, true, true
	cfg.Site = &model.SiteSettings{PortalApps: map[string]model.PortalApp{
		"wechat": {ClientID: testWeChatApp, Secret: "website-secret"},
	}}
	for _, p := range lab.sites {
		if err := p.deps.Snap.Load(3, cfg); err != nil {
			t.Fatal(err)
		}
		if p.available("wecom") || !p.available("wecom-login") || !p.available("wechat") {
			t.Fatal("approval and direct sign-in switches are independent")
		}
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	http.DefaultTransport = portalTransport(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		switch r.URL.Scheme + "://" + r.URL.Host + r.URL.Path {
		case "https://api.weixin.qq.com/sns/oauth2/access_token":
			if r.Method != "GET" || q.Get("appid") != testWeChatApp || q.Get("secret") != "website-secret" ||
				q.Get("code") != "wechat-code" || q.Get("grant_type") != "authorization_code" {
				return nil, fmt.Errorf("invalid website code exchange")
			}
			return portalJSON(map[string]string{"access_token": "personal-token", "openid": "private-open-id"}), nil
		case weComAPI + "gettoken":
			return portalJSON(map[string]string{"access_token": "corporate-token"}), nil
		case weComAPI + "auth/getuserinfo":
			if q.Get("access_token") != "corporate-token" || q.Get("code") != "wecom-login-code" {
				return nil, fmt.Errorf("invalid corporate code exchange")
			}
			return portalJSON(map[string]string{"userid": "ordinary-member"}), nil
		}
		return nil, fmt.Errorf("unexpected identity endpoint")
	})
	for _, tc := range []struct{ site, method string }{{"home2", "wechat"}, {"global", "wecom-login"}} {
		p := lab.sites[tc.site]
		path := lab.start(tc.site)
		token := strings.TrimPrefix(path, "/portal/")
		s, ok := p.lookup(token)
		if !ok || p.methodAllowed(s, s.scan, tc.method) {
			t.Fatal("direct sign-in must not approve someone else's device")
		}
		if tc.method == "wechat" {
			login := lab.request("GET", path, "", "", 200)
			if !strings.Contains(login.Header.Get("Content-Security-Policy"), "https://open.weixin.qq.com") {
				t.Error("the login page must allow redirection to the WeChat website QR page")
			}
		}
		start := lab.request("POST", path, "", "method="+tc.method, 303)
		dest, err := start.Location()
		if err != nil || dest.Scheme != "https" || len(start.Cookies()) != 1 || strings.Contains(dest.String(), "website-secret") {
			t.Fatal("invalid provider redirect")
		}
		q, cookie := dest.Query(), start.Cookies()[0]
		site, ok := model.PortalTicketSite(q.Get("state"))
		if !ok || site != tc.site || cookie.Name != model.PortalCookieName(tc.site) ||
			!cookie.Secure || !cookie.HttpOnly || q.Get("redirect_uri") != unifiedTestOrigin+"/portal/callback" {
			t.Fatal("invalid site or browser binding")
		}
		if tc.method == "wechat" {
			if dest.Host != "open.weixin.qq.com" || dest.Path != "/connect/qrconnect" || dest.Fragment != "wechat_redirect" ||
				q.Get("appid") != testWeChatApp || q.Get("scope") != "snsapi_login" || q.Get("response_type") != "code" {
				t.Fatal("invalid website QR request")
			}
		} else if dest.Host != "login.work.weixin.qq.com" || q.Get("login_type") != "CorpApp" ||
			q.Get("appid") != "corp" || q.Get("agentid") != "1" {
			t.Fatal("invalid WeCom direct sign-in request")
		}
		callback := "/portal/callback?state=" + url.QueryEscape(q.Get("state")) + "&code=" + tc.method + "-code"
		lab.request("GET", callback, "", "", 403)
		response := lab.request("GET", callback, "", "", 200, cookie)
		lab.request("GET", callback, "", "", 403, cookie)
		body, _ := io.ReadAll(response.Body)
		if tc.method == "wechat" && (!strings.Contains(string(body), "个人微信") || strings.Contains(string(body), "private-open-id") ||
			strings.Contains(string(body), "personal-token") || strings.Contains(string(body), "wechat:")) {
			t.Fatal("personal identity leaked on confirmation page")
		}
		var confirmation string
		p.mu.Lock()
		for id, f := range p.flows {
			if f.token == token && f.actor != "" && f.method == tc.method {
				confirmation = id
			}
		}
		p.mu.Unlock()
		if confirmation == "" || !strings.Contains(string(body), confirmation) {
			t.Fatal("expected device confirmation")
		}
		lab.request("POST", path, "", "method=confirm&confirmation="+confirmation, 303, cookie)
		lab.confirmAccess(tc.site, path)
		s, ok = p.lookup(token)
		if !ok || s.subject != "guest:"+s.key.mac || s.method != tc.method || strings.Contains(s.actor, "private-open-id") ||
			(tc.method == "wechat" && !strings.HasPrefix(s.actor, "wechat:")) ||
			(tc.method == "wecom-login" && s.actor != "wecom:corp:ordinary-member") {
			t.Fatal("unexpected login identity or authorization method")
		}
	}
}

func TestPortalWeChatFailures(t *testing.T) {
	l := gatewayLab(t)
	l.cfg.Portal.WeChat = true
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil || l.p.available("wechat") {
		t.Fatal("must require a site application")
	}
	l.cfg.Site = &model.SiteSettings{PortalApps: map[string]model.PortalApp{
		"wechat": {ClientID: testWeChatApp, Secret: "test-secret"},
	}}
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	g := gatewayTestClient{t, l}
	path := g.start("198.51.100.12")
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	calls := 0
	http.DefaultTransport = portalTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		switch r.URL.Query().Get("code") {
		case "bad-code":
			return portalJSON(map[string]any{"errcode": 40029, "errmsg": "test-secret", "openid": "unexpected", "access_token": "invalid"}), nil
		case "missing-openid":
			return portalJSON(map[string]string{"access_token": "incomplete"}), nil
		case "redirect":
			return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://untrusted.test/"}}}, nil
		default:
			return nil, fmt.Errorf("invalid response at %s", r.URL)
		}
	})
	for _, tc := range []struct{ query, message string }{
		{"", "微信授权已取消"}, {"&error=access_denied&code=unused", "微信授权已取消"},
		{"&code=bad-code", "微信授权码验证失败"}, {"&code=missing-openid", "微信授权码验证失败"},
		{"&code=redirect", "微信授权码验证失败"}, {"&code=network", "微信授权码验证失败"},
	} {
		start := l.form(strings.TrimPrefix(path, "/portal/"), l.p.cfg.Origin, url.Values{"method": {"wechat"}}).Result()
		dest, err := start.Location()
		if err != nil || len(start.Cookies()) != 1 {
			t.Fatal("missing QR redirect")
		}
		callback := "/portal/callback?state=" + dest.Query().Get("state") + tc.query
		r := httptest.NewRequest("GET", callback, nil)
		r.AddCookie(start.Cookies()[0])
		w := httptest.NewRecorder()
		l.p.handler().ServeHTTP(w, r)
		if w.Code != 403 || !strings.Contains(w.Body.String(), tc.message) || strings.Contains(w.Body.String(), "test-secret") {
			t.Fatalf("unexpected response to %s", tc.query)
		}
	}
	if calls != 4 {
		t.Fatal("unexpected network request on cancellation or redirect")
	}
}

func TestPortalWeComTokenReuseAndRefresh(t *testing.T) {
	p := newPortalLab(t).p
	if p.available("wecom-login") || !p.available("wecom") {
		t.Fatal("enabling approval alone must not enable direct login")
	}
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	tokens := 0
	http.DefaultTransport = portalTransport(func(r *http.Request) (*http.Response, error) {
		q := r.URL.Query()
		if r.URL.Path == "/cgi-bin/gettoken" {
			tokens++
			return portalJSON(map[string]any{"access_token": fmt.Sprintf("token-%d", tokens), "expires_in": 7200}), nil
		}
		if q.Get("code") == "outside" {
			return portalJSON(map[string]string{"openid": "external"}), nil
		}
		if q.Get("code") == "refresh" && q.Get("access_token") == "token-1" {
			return portalJSON(map[string]int{"errcode": 42001}), nil
		}
		return portalJSON(map[string]string{"userid": "member"}), nil
	})
	for _, tc := range []struct {
		method, code string
		count        int
	}{{"wecom", "first", 1}, {"wecom-login", "outside", 1}, {"wecom-login", "refresh", 2}, {"wecom", "rotated", 3}} {
		if tc.code == "rotated" {
			p.cfg.WeComSecret = "replacement"
		}
		actor, err := p.externalIdentity(context.Background(), portalApplications{PortalConfig: p.cfg}, portalFlow{method: tc.method}, tc.code)
		if tokens != tc.count || (err != nil) != (tc.code == "outside") || (err == nil && actor != "wecom:corp:member") {
			t.Fatalf("wrong identity or token request count for %s", tc.code)
		}
	}
}
