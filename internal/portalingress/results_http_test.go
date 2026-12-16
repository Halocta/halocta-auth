package portalingress_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"halocta/internal/portalingress"
)

const (
	guestOrigin  = "https://guest.example"
	legacyOrigin = "https://192.0.2.10:8843"
	guestPeer    = "192.0.2.3:1122"
	guestMAC     = "02:01:02:03:04:05"
	guestQuery   = "?login&post=https://fg.example:1003/fgtauth&userip=192.0.2.3&usermac=" + guestMAC + "&magic=test1"
	guestLogin   = "/portal/device/home1/login" + guestQuery
	publicLogin  = "/portal/guest/login" + guestQuery
)

func resultPortal(t *testing.T, socket string) http.Handler {
	t.Helper()
	h, err := portalingress.New(portalingress.Config{
		Origin: guestOrigin, LegacyControllerOrigin: legacyOrigin,
		Controllers: []portalingress.Controller{{
			ID: "home1", LoginSlug: "guest", Vendor: "fortinet", Origin: "https://fg.example:1003", ResultSocket: socket,
		}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func guestGET(h http.Handler, path, peer string, cookie *http.Cookie) *httptest.ResponseRecorder {
	return guestOriginGET(h, guestOrigin, path, peer, cookie)
}

func guestOriginGET(h http.Handler, origin, path, peer string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, origin+path, nil)
	r.RemoteAddr = peer
	r.Header.Set("X-Forwarded-For", "192.0.2.3")
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestControllerReturnLegacyOrigin(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "result.sock")
	h := resultPortal(t, socket)
	const back = "/portal/network/return"
	login := guestOriginGET(h, legacyOrigin, guestLogin, guestPeer, nil)
	cookies := login.Result().Cookies()
	if login.Code != http.StatusOK || len(cookies) != 1 || cookies[0].Domain != "" ||
		!strings.HasSuffix(login.Header().Get("Content-Security-Policy"), "form-action https://fg.example:1003 "+legacyOrigin+back) {
		t.Fatal("legacy IP login must return to its own origin")
	}
	if w := guestGET(h, back, guestPeer, cookies[0]); !strings.Contains(w.Body.String(), "<h1>未找到本次登录</h1>") {
		t.Fatal("shared origin accepted a legacy login cookie")
	}
	now := time.Now().UTC()
	serveResult(t, socket, map[string]any{"at": now, "status": "success", "ip": "192.0.2.3", "mac": guestMAC, "started_at": now})
	if w := guestOriginGET(h, legacyOrigin, back, guestPeer, cookies[0]); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<h1>认证成功</h1>") {
		t.Fatal("legacy IP return lost the original device login")
	}
}

func TestControllerReturnDedicatedOrigin(t *testing.T) {
	// Browsers share cookies across ports. A different origin on the same
	// host must still have an isolated return state and its own result feed.
	const dedicated = guestOrigin + ":8843"
	const back = "/portal/network/return"
	dir := t.TempDir()
	socket := filepath.Join(dir, "office.sock")
	h, err := portalingress.New(portalingress.Config{
		Origin: guestOrigin,
		Controllers: []portalingress.Controller{
			{ID: "home", LoginSlug: "guest", Vendor: "fortinet", Origin: "https://home.example:1003", ResultSocket: filepath.Join(dir, "home.sock")},
			{ID: "office", LoginSlug: "guest", LoginOrigin: dedicated, Vendor: "fortinet", Origin: "https://fg.example:1003", ResultSocket: socket},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if w := guestGET(h, publicLogin, guestPeer, nil); w.Code != 400 || len(w.Result().Cookies()) != 0 {
		t.Fatal("shared origin accepted the office gateway's POST address")
	}
	login := guestOriginGET(h, dedicated, publicLogin, guestPeer, nil)
	cookies := login.Result().Cookies()
	if login.Code != 200 || len(cookies) != 1 || cookies[0].Domain != "" ||
		!strings.HasSuffix(login.Header().Get("Content-Security-Policy"), "form-action https://fg.example:1003 "+dedicated+back) {
		t.Fatal("dedicated login must return to its own origin")
	}
	if w := guestGET(h, back, guestPeer, cookies[0]); !strings.Contains(w.Body.String(), "<h1>未找到本次登录</h1>") {
		t.Fatal("shared origin accepted a dedicated login cookie")
	}
	now := time.Now().UTC()
	serveResult(t, socket, map[string]any{"at": now, "status": "success", "ip": "192.0.2.3", "mac": guestMAC, "started_at": now})
	if w := guestOriginGET(h, dedicated, back, guestPeer, cookies[0]); w.Code != 200 || !strings.Contains(w.Body.String(), "<h1>认证成功</h1>") {
		t.Fatal("dedicated return lost the original device login")
	}
}

// Simulate the read-only local feed. It sends a snapshot without receiving
// request parameters, credentials or a browser token.
func serveResult(t *testing.T, socket string, record map[string]any) {
	t.Helper()
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return // A request without a valid cookie should not consult the feed.
		}
		defer conn.Close()
		if err := json.NewEncoder(conn).Encode([]map[string]any{record}); err != nil {
			t.Errorf("send result: %v", err)
		}
	}()
}

func TestControllerReturn(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "result.sock")
	const waiting = "正在确认接入"
	const unknown = "未找到本次登录"
	for _, tc := range []struct {
		name, status, title string
		peer, cookie        string
		change              func(map[string]any)
	}{
		{name: "accepted", status: "success", title: "认证成功"},
		{name: "full unsigned duration", status: "success", title: "认证成功", change: func(row map[string]any) {
			row["timeout"] = uint32(4294967295)
		}},
		{name: "denied", status: "failed", title: "认证失败", change: func(row map[string]any) {
			row["ip"], row["started_at"] = "", nil
		}},
		{name: "stopped", status: "expired", title: "本次连接已结束"},
		{name: "waiting for accounting", status: "pending", title: waiting, change: func(row map[string]any) {
			row["ip"], row["started_at"] = "", nil
		}},
		{name: "previous login", status: "success", title: waiting, change: func(row map[string]any) {
			old := time.Now().Add(-time.Minute)
			row["at"], row["started_at"] = old, old
		}},
		{name: "other IP", status: "success", title: waiting, change: func(row map[string]any) {
			row["ip"] = "192.0.2.4"
		}},
		{name: "other MAC", status: "success", title: waiting, change: func(row map[string]any) {
			row["mac"] = "02:01:02:03:04:06"
		}},
		{name: "no cookie", status: "success", title: unknown, cookie: "missing"},
		{name: "forged cookie", status: "success", title: unknown, cookie: "forged"},
		{name: "cookie copied to another IP", status: "success", title: unknown, peer: "192.0.2.4:1122"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := resultPortal(t, socket)
			login := guestGET(h, publicLogin, guestPeer, nil)
			if login.Code != http.StatusOK || !strings.Contains(login.Body.String(), `action="https://fg.example:1003/fgtauth"`) ||
				!strings.HasSuffix(login.Header().Get("Content-Security-Policy"), "form-action https://fg.example:1003 https://guest.example/portal/network/return") {
				t.Fatal("credential form must still post directly to the configured gateway")
			}
			cookies := login.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatalf("got %d result cookies", len(cookies))
			}
			c := cookies[0]
			if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" ||
				c.Domain != "" || !strings.HasPrefix(c.Name, "__Host-") || c.Value == "" || strings.Contains(c.Value, "test1") {
				t.Fatal("expected a host-only, secure result cookie for the cross-site return")
			}
			switch tc.cookie {
			case "missing":
				c = nil
			case "forged":
				c.Value = "invalid"
			}
			now := time.Now().UTC()
			row := map[string]any{
				"at": now, "status": tc.status, "ip": "192.0.2.3", "mac": guestMAC,
				"account": "g***t", "started_at": now, "timeout": 300,
			}
			if tc.change != nil {
				tc.change(row)
			}
			serveResult(t, socket, row)
			peer := tc.peer
			if peer == "" {
				peer = "192.0.2.3:4433"
			}
			w := guestGET(h, "/portal/network/return?success=1&status=success&username=forged-user&url=https://bad.example", peer, c)
			body := w.Body.String()
			_, after, _ := strings.Cut(body, "<h1>")
			heading, _, _ := strings.Cut(after, "</h1>")
			if w.Code != http.StatusOK || heading != tc.title {
				t.Fatalf("expected %s, got HTTP %d %q", tc.title, w.Code, heading)
			}
			if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" ||
				!strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") {
				t.Error("unsafe result response headers")
			}
			for _, value := range []string{"forged-user", "bad.example", "test1", guestMAC, "<form", "检查网络连接"} {
				if strings.Contains(body, value) {
					t.Errorf("unexpected result content %q", value)
				}
			}
			for _, value := range []string{"g***t", "您已连接到访客网络", "接入时间", "有效期至", "剩余时长"} {
				if strings.Contains(body, value) != (tc.title == "认证成功") {
					t.Errorf("unexpected visibility of %q on %s", value, tc.title)
				}
			}
			if tc.title == waiting && !strings.Contains(body, `content="2;url=/portal/network/return"`) {
				t.Error("waiting must refresh to the fixed return route")
			}
		})
	}
}

func TestControllerReturnRequiresDirectLogin(t *testing.T) {
	h := resultPortal(t, filepath.Join(t.TempDir(), "result.sock"))
	for _, path := range []string{
		guestLogin + "&userip=192.0.2.3",
		guestLogin + "&usermac=" + guestMAC,
		strings.Replace(guestLogin, "192.0.2.3", "192.0.2.4", 1),
		strings.Replace(guestLogin, guestMAC, "00:00:00:00:00:00", 1),
		strings.Replace(guestLogin, "&post=https://fg.example:1003/fgtauth", "", 1),
	} {
		if cookies := guestGET(h, path, guestPeer, nil).Result().Cookies(); len(cookies) > 0 {
			t.Error("issued a result cookie for ambiguous or incomplete client details")
		}
	}
	first := guestGET(h, guestLogin, guestPeer, nil).Result().Cookies()
	if len(first) != 1 {
		t.Fatal("missing initial result cookie")
	}
	second := guestGET(h, publicLogin, guestPeer, first[0]).Result().Cookies()
	if len(second) != 1 || first[0].Value == second[0].Value {
		t.Fatal("a new login must rotate the result cookie")
	}
	stale := guestGET(h, "/portal/network/return/", guestPeer, first[0])
	if stale.Code != http.StatusOK || !strings.Contains(stale.Body.String(), "<h1>未找到本次登录</h1>") {
		t.Fatal("the previous login was not invalidated")
	}
}

func TestControllerInvalidEntry(t *testing.T) {
	h := resultPortal(t, filepath.Join(t.TempDir(), "result.sock"))
	for _, test := range []struct {
		path string
		code int
	}{
		{strings.Replace(publicLogin, "fg.example", "bad.example", 1), http.StatusBadRequest},
		{publicLogin + "&post=https://fg.example:1003/fgtauth", http.StatusBadRequest},
		{strings.Replace(guestLogin, "fg.example", "bad.example", 1), http.StatusBadRequest},
		{strings.Replace(guestLogin, "home1", "missing", 1), http.StatusNotFound},
		{strings.Replace(guestLogin, "/login?", "/login/stale?", 1), http.StatusNotFound},
	} {
		w := guestGET(h, test.path, guestPeer, nil)
		if w.Code != test.code || len(w.Result().Cookies()) != 0 || strings.Contains(w.Body.String(), "<form") ||
			!strings.Contains(w.Body.String(), "暂时无法接入") {
			t.Errorf("expected an explanatory HTTP %d error without a form or cookie, got HTTP %d", test.code, w.Code)
		}
	}
}

func TestSSIDRedirectToGatewayOnlyShowsDiagnostic(t *testing.T) {
	h := resultPortal(t, filepath.Join(t.TempDir(), "result.sock"))
	for _, tc := range []struct{ origin, title string }{
		{"http://192.0.2.5:2066", "设备回传需要 HTTPS"},
		{"https://192.0.2.5:2067", "登录地址不匹配"},
		{"https://foreign.example:2067", "暂时无法接入"},
	} {
		path := strings.Replace(guestLogin, "https://fg.example:1003", tc.origin, 1) + "&apmac=02:01:02:03:04:10&ssid=Demo"
		resp := guestGET(h, path, guestPeer, nil)
		body := resp.Body.String()
		if resp.Code != http.StatusBadRequest || len(resp.Result().Cookies()) != 0 ||
			!strings.Contains(resp.Header().Get("Content-Security-Policy"), "form-action 'none'") ||
			!strings.Contains(body, "<h1>"+tc.title+"</h1>") || strings.Contains(body, "test1") || strings.Contains(body, "foreign.example") || strings.Contains(body, "<form") {
			t.Errorf("unexpected response to %q, HTTP %d", tc.origin, resp.Code)
		}
	}
}
