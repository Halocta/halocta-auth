package portalingress

import (
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestIngressDedicatedOrigins(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(model.PortalIngressSiteHeader) != "global" || r.Header.Get("X-Forwarded-Host") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Seen-Host", r.Host)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()
	cfg := Config{Origin: "https://gateway.example.test",
		LegacyControllerOrigin: "https://192.0.2.10:8843",
		PortalOrigins:          []string{"https://office.example.test", "https://guest.local:8843"},
		Sites:                  []Site{{ID: "global", Upstream: site.URL, Gateways: []string{"visitor"}}},
		Controllers:            []Controller{{ID: "edge", LoginSlug: "campus", Vendor: "fortinet", Origin: "https://controller.example.test"}},
	}
	handler, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	ticket := "global." + strings.Repeat("A", 32)
	const api = "/portal/api/gateways/visitor/grants"
	const login = "/portal/campus/login?magic=a"
	const oldIP = "192.0.2.10:8843"
	for _, tc := range []struct {
		method, host, path string
		want               int
	}{
		{"GET", "gateway.example.test", api, 204},
		{"GET", "gateway.example.test", "/portal/campus", 204},
		{"GET", "gateway.example.test", login, 200},
		{"GET", "gateway.example.test", "/portal/network/return", 200},
		{"GET", "Office.example.test:443", "/portal/campus?ticket=" + ticket, 204},
		{"GET", "office.example.test", "/portal/callback?state=" + ticket, 204},
		{"POST", "guest.local:8843", "/portal/" + ticket, 204},
		{"GET", "guest.local:8843", "/portal/", 200},
		{"GET", "guest.local:8843", "/", 200},
		{"GET", "guest.local:8843", api, 404},
		{"GET", "office.example.test", "/portal/api/approvals", 404},
		{"GET", "office.example.test", ControllerPath("edge"), 404},
		{"GET", "office.example.test", login, 404},
		{"GET", "office.example.test", "/portal/network/return", 404},
		{"GET", oldIP, "/portal/device/edge/login?magic=a", 200},
		{"GET", oldIP, login, 200},
		{"GET", oldIP, "/portal/network/return", 200},
		{"GET", oldIP, "/", 404},
		{"GET", oldIP, "/healthz", 404},
		{"GET", oldIP, "/portal/campus", 404},
		{"GET", oldIP, "/portal/callback?state=" + ticket, 404},
		{"POST", oldIP, "/portal/" + ticket, 404},
		{"GET", oldIP, api, 404},
		{"GET", oldIP, "/portal/api/approvals", 404},
		{"GET", "192.0.2.10", login, 421},
		{"GET", "192.0.2.11:8843", login, 421},
		{"GET", "office.example.test:8443", "/portal/" + ticket, 421},
		{"GET", "guest.local", "/portal/campus", 421},
		{"GET", "guest.local:8843:443", "/portal/campus", 421},
		{"GET", "other.example.test", "/healthz", 421},
		{"GET", "other.example.test", api, 421},
		{"GET", "127.0.0.1:18843", "/healthz", 421},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Host = tc.host
		req.Header.Set("X-Forwarded-Host", "gateway.example.test")
		req.Header.Set(model.PortalIngressSiteHeader, "spoof")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != tc.want || (tc.want == http.StatusNoContent && w.Header().Get("Seen-Host") != tc.host) {
			t.Errorf("%s %s%s returned %d with Host %q, want %d", tc.method, tc.host, tc.path, w.Code, w.Header().Get("Seen-Host"), tc.want)
		}
	}
	req := httptest.NewRequest("GET", "http://127.0.0.1:18843/healthz", nil)
	req.RemoteAddr = "127.0.0.1:22222"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("loopback health check returned %d", w.Code)
	}
}

func TestIngressLegacyControllerOrigin(t *testing.T) {
	cfg := Config{Origin: "https://guest.example.test",
		Sites:       []Site{{ID: "global", Upstream: "https://192.0.2.5:8843"}},
		Controllers: []Controller{{ID: "hotel", LoginSlug: "front-desk", Vendor: "aruba", Origin: "https://192.0.2.3"}},
	}
	const old = "https://192.0.2.10:8843"
	const path = "/portal/front-desk/login?url=https://untrusted.example"
	for _, legacy := range []string{"", old} {
		cfg.LegacyControllerOrigin = legacy
		h, err := New(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, origin := range []string{cfg.Origin, old} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", origin+path, nil))
			if origin == old && legacy == "" {
				if w.Code != http.StatusMisdirectedRequest {
					t.Fatal("legacy IP accepted without explicit opt-in")
				}
				continue
			}
			body := w.Body.String()
			if w.Code != http.StatusOK || !strings.Contains(body, `name="url" value="`+origin+`/portal/network/return"`) ||
				!strings.Contains(body, `action="https://192.0.2.3/swarm.cgi"`) || strings.Contains(body, "untrusted.example") {
				t.Errorf("incorrect return origin or form action for %s", origin)
			}
		}
	}
	for _, bad := range []string{"http://192.0.2.10", "https://old.example.test", old + "/", old + "?a=1", cfg.Controllers[0].Origin, cfg.Sites[0].Upstream} {
		cfg.LegacyControllerOrigin = bad
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("accepted invalid legacy controller origin %q", bad)
		}
	}
	cfg.Origin, cfg.LegacyControllerOrigin = old, old
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("legacy origin duplicates shared origin")
	}
	cfg.Origin, cfg.Controllers = "https://guest.example.test", nil
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("legacy origin has no controller")
	}
}

func TestIngressRejectsConflictingOrigins(t *testing.T) {
	cfg := Config{Origin: "https://gateway.example.test:443",
		Sites:       []Site{{ID: "global", Upstream: "https://site.local:8843"}},
		Controllers: []Controller{{ID: "edge", Vendor: "fortinet", Origin: "https://controller.example.test"}},
	}
	for _, aliases := range [][]string{
		{"https://gateway.example.test"}, {"https://site.local:8843"}, {"https://controller.example.test"},
		{"https://guest.test", "https://guest.test"}, {"https://guest.test:443"}, {"http://guest.test"},
		{"https://*.guest.test"}, {"https://guest.test/path"},
	} {
		cfg.PortalOrigins = aliases
		if _, err := New(cfg, nil); err == nil {
			t.Errorf("accepted invalid dedicated portal origins %q", aliases)
		}
	}
	cfg.Sites = nil
	cfg.PortalOrigins = []string{"https://guest.test"}
	if _, err := New(cfg, nil); err == nil {
		t.Fatal("accepted dedicated domain for controller-only deployment")
	}
}

func TestUnifiedIngressVerifiesSiteTLS(t *testing.T) {
	site := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(model.PortalIngressSiteHeader) != "global" || r.Header.Get("X-Forwarded-For") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer site.Close()
	config := Config{Origin: "https://portal.example.test", Sites: []Site{
		{ID: "global", Upstream: site.URL, Gateways: []string{"visitor"}},
	}}
	useIngress := func(roots *x509.CertPool, want int) {
		handler, err := New(config, roots)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", config.Origin+"/portal/api/gateways/visitor/grants", nil)
		req.Header.Set(model.PortalIngressSiteHeader, "unexpected-site")
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("TLS upstream returned %d, want %d", w.Code, want)
		}
	}
	useIngress(nil, http.StatusBadGateway)
	roots := x509.NewCertPool()
	roots.AddCert(site.Certificate())
	useIngress(roots, http.StatusNoContent)
}

func TestUnifiedIngressRejectsAmbiguousGatewayRegistration(t *testing.T) {
	config := Config{Origin: "https://portal.example.test", Sites: []Site{
		{ID: "global", Upstream: "http://127.0.0.1:8880", Gateways: []string{"visitor"}},
		{ID: "home2", Upstream: "https://home2.example.test:8843", Gateways: []string{"visitor"}},
	}}
	if _, err := New(config, nil); err == nil {
		t.Fatal("one gateway must have an unambiguous home site")
	}
	config.Sites[1].Gateways = nil
	config.Sites[1].Upstream = "http://home2.example.test:8843"
	if _, err := New(config, nil); err == nil {
		t.Fatal("remote site connections must use TLS")
	}
}
