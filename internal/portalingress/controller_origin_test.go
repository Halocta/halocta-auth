package portalingress

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"halocta/internal/portaldevice"
)

func TestControllerLoginOrigins(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Seen-Host", r.Host)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()
	const (
		shared  = "https://shared.example"
		legacy  = "https://192.0.2.10:8843"
		mixed   = "https://mixed.example"
		private = "https://office.example:8843"
		login   = "/portal/lobby/login"
		back    = "/portal/network/return"
		session = "/portal/terrace/login/Session123?ap_ip=192.0.2.4&ap_port=2067"
	)
	h, err := New(Config{
		Origin: shared, LegacyControllerOrigin: legacy, PortalOrigins: []string{mixed},
		Sites: []Site{{ID: "east", Upstream: site.URL, Gateways: []string{"gw"}}},
		Controllers: []Controller{
			{ID: "edge", LoginSlug: "lobby", Vendor: "aruba", Origin: "https://iap.example"},
			{ID: "hall", LoginSlug: "lobby", LoginOrigin: mixed, Vendor: "aruba", Origin: "https://hall.example"},
			{ID: "office", LoginSlug: "lobby", LoginOrigin: private, Vendor: "aruba", Origin: "https://office-ap.example"},
			{ID: "outside", LoginSlug: "terrace", LoginOrigin: private, Vendor: "fortinet", Origin: "https://bridge.example:2067",
				Bridge: &portaldevice.FortiAPBridge{AccessPoints: []string{"192.0.2.4:2067"}, PostPath: "/fgtauth", SessionField: "magic", ReturnField: "url"}},
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		origin, path string
		status       int
		target       string
	}{
		{shared, login, 200, "https://iap.example/swarm.cgi"},
		{legacy, login, 200, "https://iap.example/swarm.cgi"},
		{mixed, login, 200, "https://hall.example/swarm.cgi"},
		{private, login, 200, "https://office-ap.example/swarm.cgi"},
		{private, session, 200, "https://bridge.example:2067/fgtauth"},
		{private, back, 200, ""},
		{mixed, back, 200, ""},
		{mixed, "/portal/lobby", 204, ""},
		{mixed, "/portal/sponsors?site=east", 204, ""},
		{private, "/portal/lobby", 404, ""},
		{private, "/portal/sponsors?site=east", 404, ""},
		{private, "/", 404, ""},
		{private, "/healthz", 404, ""},
		{private, "/portal/api/gateways/gw/grants", 404, ""},
		{mixed, "/portal/api/approvals", 404, ""},
		{mixed, "/portal/api/gateways/gw/grants", 404, ""},
		{shared, "/portal/api/gateways/gw/grants", 204, ""},
		{legacy, session, 404, ""},
		{shared, session, 404, ""},
		{mixed, session, 404, ""},
		{private, ControllerPath("edge"), 404, ""},
		{private, ControllerPath("office"), 404, ""},
		{mixed, ControllerPath("hall"), 404, ""},
		{legacy, ControllerPath("office"), 404, ""},
		{shared, ControllerPath("office"), 404, ""},
		{"https://office.example", login, 421, ""},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.origin+tc.path, nil)
		req.Header.Set("X-Forwarded-Host", "office.example:8843")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Code != tc.status || w.Header().Get("Location") != "" || (tc.status == 204 && w.Header().Get("Seen-Host") != req.Host) {
			t.Errorf("%s%s returned %d, want %d without a redirect", tc.origin, tc.path, w.Code, tc.status)
		}
		if tc.target != "" {
			if !strings.Contains(body, `action="`+tc.target+`"`) || !strings.Contains(body, `name="url" value="`+tc.origin+back+`"`) ||
				(tc.path == session && !strings.Contains(body, `name="magic" value="Session123"`)) {
				t.Errorf("incorrect device, return origin or session at %s%s", tc.origin, tc.path)
			}
		} else if strings.Contains(body, "<form") {
			t.Errorf("unexpected form at %s%s", tc.origin, tc.path)
		}
	}
}

func TestControllerLoginOriginValidation(t *testing.T) {
	const shared = "https://guest.example:443"
	c := Controller{ID: "fg", LoginSlug: "lobby", LoginOrigin: "https://office.example", Vendor: "fortinet", Origin: "https://fg.example:1003", ResultSocket: "/run/fg.sock"}
	cfg := Config{Origin: shared, Controllers: []Controller{c}}
	if _, err := New(cfg, nil); err != nil {
		t.Fatal(err)
	}
	reject := func(name string, cfg Config) {
		t.Helper()
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, raw := range []string{"https://guest.example", "https://OFFICE.example", "https://office.example:443", "https://office.example/", "office.example", "http://office.example", "https://192.0.2.5:8843", "https://localhost", "https://*.example", "https://office.example?q=a", "https://fg.example:1003"} {
		bad := c
		bad.LoginOrigin = raw
		reject(raw, Config{Origin: shared, Controllers: []Controller{bad}})
	}
	for _, slug := range []string{"", "device", "network", "office/login", "Office", "../test"} {
		bad := c
		bad.LoginSlug = slug
		reject("invalid path "+slug, Config{Origin: shared, Controllers: []Controller{bad}})
	}
	for _, other := range []Controller{
		{ID: "duplicate-path", LoginSlug: c.LoginSlug, LoginOrigin: c.LoginOrigin, Vendor: "aruba", Origin: "https://ap.example"},
		{ID: c.ID, Vendor: "aruba", Origin: "https://ap.example"},
		{ID: "duplicate-feed", Vendor: "fortinet", Origin: "https://ap.example", ResultSocket: c.ResultSocket},
		{ID: "cross-origin", Vendor: "aruba", Origin: "https://Office.example:443"},
		{ID: "shared-target", LoginOrigin: "https://other.example", LoginSlug: "guest", Vendor: "aruba", Origin: "https://guest.example"},
	} {
		reject(other.ID, Config{Origin: shared, Controllers: []Controller{other, c}})
	}
	cfg.LegacyControllerOrigin = "https://192.0.2.11:8843"
	reject("compatibility IP with dedicated controllers only", cfg)
	cfg.Controllers = append(cfg.Controllers, Controller{ID: "default", Vendor: "aruba", Origin: "https://ap.example"})
	cfg.Controllers[0].Origin = cfg.LegacyControllerOrigin
	reject("dedicated controller targeting compatibility IP", cfg)
	cfg.Controllers[0] = Controller{ID: "ap", Vendor: "fortinet", LoginOrigin: c.LoginOrigin, LoginSlug: c.LoginSlug,
		Bridge: &portaldevice.FortiAPBridge{CheckOnly: true, AccessPoints: []string{"192.0.2.11:8843"}}}
	reject("dedicated FortiAP targeting compatibility IP", cfg)
	cfg.Controllers[0] = c
	cfg.Sites = []Site{{ID: "site", Upstream: "https://office.example:443"}}
	reject("dedicated domain as site upstream", cfg)
}
