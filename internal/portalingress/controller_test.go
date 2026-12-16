package portalingress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
)

func TestBridgeDiagnosticDoesNotLogRequestValues(t *testing.T) {
	c := Controller{Bridge: &portaldevice.FortiAPBridge{AccessPoints: []string{"192.0.2.4:2066"}, CheckOnly: true}}
	q := url.Values{"magic": {"private-session"}, "post": {"https://untrusted.example:1003/fgtauth"}, "arbitrary-key": {"private"}}
	if got := c.checkRedirect(q, "", "192.0.2.9", false); got != "result=mismatch post magic other_fields post_https post_fgtauth" {
		t.Errorf("gateway report: %q", got)
	}
	q = url.Values{"ap_ip": {"192.0.2.4"}, "ap_port": {"2066"}, "url": {"https://untrusted.example/private"}}
	if got := c.checkRedirect(q, "private", "192.0.2.4", true); got != "result=match path_session ap_ip ap_port url ap_ip_equals_peer registered_pair" {
		t.Errorf("bridge report: %q", got)
	}
	c.Bridge = &portaldevice.FortiAPBridge{FGTAuth: true, CheckOnly: true}
	q = url.Values{"post": {"http://192.0.2.4:2066/fgtauth"}, "userip": {"192.0.2.9"}, "magic": {"private"}}
	const prefix = "result=match post magic userip post_http post_fgtauth"
	if got := c.checkRedirect(q, "", "192.0.2.9", true); got != prefix+" post_ip_differs_from_userip userip_equals_peer" {
		t.Errorf("different client and POST addresses: %q", got)
	}
	q.Set("userip", "192.0.2.4")
	if got := c.checkRedirect(q, "", "192.0.2.9", true); got != prefix+" post_ip_equals_userip" {
		t.Errorf("identical reported addresses: %q", got)
	}
	q.Add("userip", "192.0.2.9")
	if got := c.checkRedirect(q, "", "192.0.2.9", true); strings.Contains(got, "equals_") || strings.Contains(got, "differs_") {
		t.Errorf("ambiguous userip must not be used: %q", got)
	}
}

func TestControllerForms(t *testing.T) {
	cfg := Config{Origin: "https://guest.example", Controllers: []Controller{
		{ID: "home1", Vendor: "fortinet", Origin: "https://fg.example:1003"},
		{ID: "west", Vendor: "cisco", Origin: "https://wlc.example"},
		{ID: "hotel", Vendor: "aruba", Origin: "https://iap.example"},
	}, Page: &model.PortalPage{Brand: "Visitor <office>", Layout: "classic"}}
	h, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, q  string
		code   int
		fields []string
	}{
		{"home1", "magic=4f2c&post=https%3A%2F%2Ffg.example%3A1003%2Ffgtauth", 200, []string{`action="https://fg.example:1003/fgtauth"`, `name="magic" value="4f2c"`, `name="username"`}},
		{"home1", "magic=4f2c&url=https://untrusted.example", 200, nil},
		{"home1", "login&magic=4f2c&post=https://fg.example:1003/fgtauth&apmac=00:00:00:00:00:00&userip=192.0.2.3", 200, []string{`action="https://fg.example:1003/fgtauth"`}},
		{"home1", "login&magic=4f2c&post=https://192.0.2.5:2067/fgtauth", 400, nil},
		{"west", "switch_url=https://wlc.example:443/login.html&redirect=https://untrusted.example", 200, []string{`action="https://wlc.example/login.html"`, `name="buttonClicked" value="4"`, `name="redirect_url" value="https://guest.example/portal/network/return"`}},
		{"hotel", "url=https://untrusted.example", 200, []string{`action="https://iap.example/swarm.cgi"`, `name="cmd" value="authenticate"`, `name="user"`}},
		{"unknown", "", 404, nil}, {"west", "", 400, nil}, {"home1", "", 400, nil},
		{"west", "switch_url=https://wlc.example/other", 400, nil},
		{"home1", "magic=a&post=https://untrusted.example/fgtauth", 400, nil},
		{"home1", "magic=a&magic=b", 400, nil}, {"home1", "magic=%00", 400, nil},
		{"home1", "magic=a&post=http://fg.example:1003/fgtauth", 400, nil},
	} {
		req := httptest.NewRequest("GET", cfg.Origin+ControllerPath(tc.id)+"?"+tc.q, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Code != tc.code || strings.Contains(body, "untrusted.example") {
			t.Errorf("%s status %d", tc.id, w.Code)
		}
		if tc.code == 200 {
			for _, part := range append(tc.fields, `method="post"`, `name="password"`, "Visitor &lt;office&gt;") {
				if !strings.Contains(body, part) {
					t.Errorf("%s missing %s", tc.id, part)
				}
			}
			if strings.Count(body, "<form") != 1 || strings.Contains(body, `name="otp"`) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action https://") || w.Header().Get("Referrer-Policy") != "no-referrer" {
				t.Error(tc.id)
			}
		} else if strings.Contains(body, "<form") {
			t.Error("unexpected form")
		}
	}
	for _, x := range []struct {
		method, path string
		code         int
	}{{"POST", ControllerPath("home1"), 405}, {"GET", "/portal/network/return", 200}} {
		req := httptest.NewRequest(x.method, cfg.Origin+x.path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != x.code || strings.Contains(w.Body.String(), "已连接访客网络") {
			t.Errorf("%s %d", x.path, w.Code)
		}
	}
}

func TestControllerConfig(t *testing.T) {
	c := Controller{ID: "west", Vendor: "aruba", Origin: "https://ap.example"}
	for _, bad := range []string{"https://guest.example:443", "https://user@ap.example", "https://ap.example/", "https://*.example", "https://ap.example:0", "https://ap.example:66666", "https://127.1", "http://ap.example", "https://ap.example?evil", "https://example.org;", "https://[::1]"} {
		c.Origin = bad
		if _, err := New(Config{Origin: "https://guest.example", Controllers: []Controller{c}}, nil); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	c.Origin = "https://ap.example"
	for _, rows := range [][]Controller{{c, c}, {{ID: "device", Vendor: "h3c", Origin: c.Origin}}, {{ID: "../e", Vendor: "aruba", Origin: c.Origin}}} {
		if _, err := New(Config{Origin: "https://guest.example", Controllers: rows}, nil); err == nil {
			t.Error(rows)
		}
	}
	// Mixed native profiles and existing ticket routes share an origin.
	h, err := New(Config{Origin: "https://guest.example", Controllers: []Controller{c}, Sites: []Site{{ID: "site-a", Upstream: "https://backend.example"}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "https://other.example"+ControllerPath(c.ID), nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusMisdirectedRequest {
		t.Fatal(w.Code)
	}
}

func TestControllerLoginSlug(t *testing.T) {
	const base = "https://guest.example"
	c := Controller{ID: "fortinet-192-0-2-1", Vendor: "fortinet", Origin: "https://fg.example:1003"}
	for _, slug := range []string{"device", "api", "network", "teams", "callback", "sponsors", "Lobby", "a/b", "../guest", strings.Repeat("x", 32), strings.Repeat("a", 64)} {
		c.LoginSlug = slug
		if _, err := New(Config{Origin: base, Controllers: []Controller{c}}, nil); err == nil {
			t.Errorf("accepted invalid login slug %q", slug)
		}
	}
	c.LoginSlug = "lobby"
	other := Controller{ID: "branch", LoginSlug: c.LoginSlug, Vendor: "fortinet", Origin: "https://branch.example:1003"}
	if _, err := New(Config{Origin: base, Controllers: []Controller{c, other}}, nil); err == nil {
		t.Fatal("accepted duplicate public login path")
	}
	other.LoginSlug = "" // Old configuration only has an inventory ID.
	h, err := New(Config{Origin: base, Controllers: []Controller{c, other}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	const query = "?login&magic=a-1&post=https://fg.example:1003/fgtauth"
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{"GET", "/portal/lobby/login" + query, 200},
		{"GET", "/portal/device/fortinet-192-0-2-1/login" + query, 200},
		{"GET", "/portal/lobby/login" + query + "&magic=second", 400},
		{"GET", "/portal/lobby/login?magic=a-1&post=https://branch.example:1003/fgtauth", 400},
		{"GET", "/portal/lobby/login?magic=a-1&post=http://fg.example:1003/fgtauth", 400},
		{"GET", "/portal/lobby/login/stale" + query, 404},
		{"GET", "/portal/branch/login?magic=a-1", 404},
		{"GET", "/portal/fortinet-192-0-2-1/login" + query, 404},
		{"GET", "/portal/device/lobby/login" + query, 404},
		{"POST", "/portal/lobby/login" + query, 405},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, base+tc.path, nil))
		body := w.Body.String()
		if w.Code != tc.status || w.Header().Get("Location") != "" || strings.Contains(body, c.ID) {
			t.Errorf("%s %s returned %d, expected %d with no redirect or device ID", tc.method, tc.path, w.Code, tc.status)
		}
		if tc.status == 200 {
			if !strings.Contains(body, `action="https://fg.example:1003/fgtauth"`) || !strings.Contains(body, `name="magic" value="a-1"`) {
				t.Errorf("incorrect form for %s", tc.path)
			}
		} else if strings.Contains(body, "<form") {
			t.Errorf("unexpected login form for %s", tc.path)
		}
	}
}

func TestFortiAPBridge(t *testing.T) {
	const base = "https://guest.example"
	const session = "/ABCabcdefghijklm"
	const params = "?url=http%3A%2F%2Funtrusted.example%2F&ap_ip=192.0.2.4&ap_port=2066"
	aps := []string{"192.0.2.4:2066", "192.0.2.5:2066"}
	c := Controller{ID: "fortinet-lab", LoginSlug: "lobby", Vendor: "fortinet", Origin: "https://login.example:2066", Bridge: &portaldevice.FortiAPBridge{
		AccessPoints: aps, PostPath: "/fgtauth", SessionField: "magic", ReturnField: "url",
	}}
	check := func(c Controller, method, path string, status int, fields ...string) {
		t.Helper()
		h, err := New(Config{Origin: base, Controllers: []Controller{c}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, base+path, nil))
		body := w.Body.String()
		if w.Code != status || w.Header().Get("Location") != "" || strings.Contains(body, "untrusted.example") || strings.Contains(body, c.ID) {
			t.Fatalf("%s %s returned %d", method, path, w.Code)
		}
		if status != 200 || c.Bridge.CheckOnly {
			if strings.Contains(body, "<form") || strings.Contains(body, session[1:]) {
				t.Fatal("unexpected form or session")
			}
		} else if !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action https://") ||
			w.Header().Get("Referrer-Policy") != "no-referrer" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("unprotected bridge form")
		}
		for _, part := range fields {
			if !strings.Contains(body, part) {
				t.Errorf("%s missing %s", path, part)
			}
		}
	}
	run := func(c Controller, method, path string, status int, fields ...string) {
		t.Helper()
		check(c, method, "/portal/lobby/login"+path, status, fields...)
		check(c, method, "/portal/device/fortinet-lab/login"+path, status, fields...)
	}
	run(c, "GET", session+params, 200, `action="https://login.example:2066/fgtauth"`, `name="magic" value="ABCabcdefghijklm"`, `name="url" value="https://guest.example/portal/network/return"`, `name="password"`)
	run(c, "GET", session+"?ap_ip=192.0.2.5&ap_port=2066", 200, `action="https://login.example:2066/fgtauth"`)
	withoutOrigin := c
	withoutOrigin.Origin = ""
	if _, err := New(Config{Origin: base, Controllers: []Controller{withoutOrigin}}, nil); err == nil {
		t.Fatal("missing trusted login destination")
	}
	for _, bad := range []string{params, "?magic=abc", session, session + "?ap_ip=192.0.2.4&ap_port=443",
		session + "?ap_ip=192.0.2.6&ap_port=2066", session + params + "&ap_ip=192.0.2.4", session + params + "&ap_port=2066",
		session + params + "&post=https://untrusted.example", session + params + "&magic=test", session + params + "&url=x",
		session + params + "&invalid=%zz", "/%2e%2e" + params, "/a%2Fb" + params, "/" + strings.Repeat("x", 257) + params} {
		run(c, "GET", bad, 400)
	}
	run(c, "POST", session+params, 405)
	c.Origin = "https://ap-auth.example:2066"
	c.Bridge = &portaldevice.FortiAPBridge{AccessPoints: aps, PostPath: "/login/{session}", UsernameField: "user", PasswordField: "pass"}
	run(c, "GET", session+params, 200, `action="https://ap-auth.example:2066/login/ABCabcdefghijklm"`, `name="user"`, `name="pass"`)
	c.Bridge = &portaldevice.FortiAPBridge{AccessPoints: aps, CheckOnly: true}
	run(c, "GET", session+params, 200, "访客入口已连接")
	run(c, "GET", "?login&post=http%3A%2F%2F192.0.2.4%3A1000%2Ffgtauth&magic=ABCabcdefghijklm&ssid=test", 200, "设备回传需要 HTTPS", "192.0.2.4:1000")
	run(c, "GET", "?login&post=https://ap-auth.example:2066/fgtauth&magic=ABCabcdefghijklm", 200, "已收到 HTTPS 回传地址", "ap-auth.example:2066")
	c.Bridge = &portaldevice.FortiAPBridge{FGTAuth: true}
	run(c, "GET", "?login&post=https://ap-auth.example:2066/fgtauth&magic=TestSession&ssid=guest", 200, `action="https://ap-auth.example:2066/fgtauth"`, `name="magic" value="TestSession"`)
	for _, params := range []string{"?magic=TestSession", "?magic=TestSession&post=http://ap-auth.example:2066/fgtauth", "?magic=TestSession&post=https://ap-auth.example:2067/fgtauth", "?magic=TestSession&post=https://other.example:2066/fgtauth", "?magic=TestSession&post=https://ap-auth.example:2066/fgtauth&ap_ip=192.0.2.4"} {
		run(c, "GET", params, 400)
	}
	c.Bridge = &portaldevice.FortiAPBridge{FGTAuth: true, CheckOnly: true}
	c.Origin = ""
	const autoHTTP = "?login&post=http://192.0.2.5:2066/fgtauth&magic=ABCabcdefghijklm&userip=192.0.2.3&ssid=test"
	const manualHTTPS = "?login&post=https://192.0.2.5:2067/fgtauth&magic=ABCabcdefghijklm&userip=192.0.2.3&ssid=test"
	run(c, "GET", manualHTTPS, 200, "已收到 HTTPS 回传地址", "192.0.2.5:2067")
	run(c, "GET", autoHTTP, 200, "设备回传需要 HTTPS", "192.0.2.5:2066")
	run(c, "GET", "?login&magic=ABCabcdefghijklm", 400)
	for _, bad := range []string{"http://user:pass@ap.example/fgtauth", "http://ap.example/other", "https://ap.example/fgtauth%3Fextra", "http://ap.example:70000/fgtauth", "https://ap.example/fgtauth&post=other", "https://ap.example/fgtauth&magic=other", "javascript:invalid"} {
		run(c, "GET", "?magic=ABCabcdefghijklm&post="+bad, 400)
	}
	c.Origin = "https://192.0.2.5:2067"
	c.Bridge = &portaldevice.FortiAPBridge{FGTAuth: true}
	run(c, "GET", autoHTTP, 400)
	run(c, "GET", manualHTTPS, 200, `action="https://192.0.2.5:2067/fgtauth"`)
	for _, b := range []portaldevice.FortiAPBridge{
		{FGTAuth: true, AccessPoints: aps}, {FGTAuth: true, PostPath: "/test"},
		{AccessPoints: aps}, {AccessPoints: aps, PostPath: "//other", SessionField: "token"},
		{AccessPoints: aps, PostPath: "/x/../y", SessionField: "token"},
		{AccessPoints: aps, PostPath: "/login/{session}", SessionField: "magic"},
		{AccessPoints: aps, PostPath: "/login", SessionField: "password"},
		{AccessPoints: aps, CheckOnly: true, PostPath: "/login"},
		{AccessPoints: []string{"127.0.0.1:2066"}, CheckOnly: true},
		{AccessPoints: []string{"192.0.2.3:0"}, CheckOnly: true},
		{AccessPoints: []string{aps[0], aps[0]}, CheckOnly: true},
	} {
		c.Bridge = &b
		if _, err := New(Config{Origin: base, Controllers: []Controller{c}}, nil); err == nil {
			t.Fatal("invalid AP binding", b)
		}
	}
}
