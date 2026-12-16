package adminapi

import (
	"encoding/json"
	"net/http"
	"halocta/internal/ratelimit"
	"strings"
	"testing"
)

func TestManagementLoginLockoutAndAudit(t *testing.T) {
	ts, ms, _ := testServer(t)
	for range ratelimit.Default.MaxFailures {
		code, body := call(t, ts, http.MethodPost, "/v1/login", "", `{"username":"admin","password":"wrong"}`)
		if code != 401 || !strings.Contains(body, "invalid credentials") {
			t.Fatalf("denied login returned %d", code)
		}
	}
	code, _ := call(t, ts, http.MethodPost, "/v1/login", "", `{"username":"admin","password":"password1"}`)
	if code != 429 || len(ms.sessions) != 0 {
		t.Fatalf("lockout returned %d, sessions %d", code, len(ms.sessions))
	}
	if len(ms.audits) != ratelimit.Default.MaxFailures {
		t.Fatal("missing denied login audit entries")
	}
	for _, a := range ms.audits {
		if a.Action != "admin.login" || a.Username != "admin" || len(a.Detail) != 1 || a.Detail["result"] != "denied" {
			t.Fatal("unexpected login audit fields")
		}
	}
}

func TestParallelConsoleCookies(t *testing.T) {
	var main, onboarding Server
	main.SetBrowserOrigin("https://console.example")
	onboarding.SetBrowserOrigin("https://console.example:8443")
	req, _ := http.NewRequest("GET", "https://console.example/", nil)
	req.AddCookie(&http.Cookie{Name: main.cookieName, Value: "first"})
	req.AddCookie(&http.Cookie{Name: onboarding.cookieName, Value: "second"})
	for server, want := range map[*Server]string{&main: "first", &onboarding: "second"} {
		if token, browser := server.sessionToken(req); !browser || token != want {
			t.Fatal("parallel installations must retain separate sessions")
		}
	}
}

func TestBrowserCookieSession(t *testing.T) {
	ts, _, _ := testServer(t)
	req, _ := http.NewRequest("POST", ts.URL+"/v1/login", strings.NewReader(`{"username":"admin","password":"password1"}`))
	req.Header.Set(browserHeader, "console")
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	cookies := res.Cookies()
	if res.StatusCode != 200 || body["token"] != nil || len(cookies) != 1 {
		t.Fatal("unexpected browser login response")
	}
	c := cookies[0]
	if c.Name != browserCookie || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
		t.Fatal("invalid cookie attributes")
	}
	for _, tc := range []struct {
		method, path, header string
		want                 int
	}{
		{"GET", "/v1/me", "", 200},
		{"POST", "/v1/logout", "", 403},
		{"POST", "/v1/logout", "console", 204},
		{"GET", "/v1/me", "", 401},
	} {
		req, _ := http.NewRequest(tc.method, ts.URL+tc.path, nil)
		req.AddCookie(c)
		if tc.header != "" {
			req.Header.Set(browserHeader, tc.header)
		}
		res, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Fatalf("%s %s: got %d, want %d", tc.method, tc.path, res.StatusCode, tc.want)
		}
	}
}
