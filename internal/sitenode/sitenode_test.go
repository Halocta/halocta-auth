package sitenode

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"halocta/internal/snapshot"
)

func TestPortalPassSourceRefresh(t *testing.T) {
	// A legacy settings block may supply other site policy but must neither
	// provide the pass nor retain a credential from the preceding response.
	responses := make(chan string, 3)
	responses <- `{"version":1,"settings":{"radius_ttls_pap":true},"config":{"portal":{"gateway_enabled":true,"gateway_group":"edge","guest_pass":true,"guest_group":"visitors"},"site":{"portal_passes":[{"username":"guest","hash":"test-only","minutes":45,"expires_at":"2099-12-31T00:00:00Z"}]}}}`
	responses <- `{"version":2,"settings":{"radius_ttls_pap":true,"portal_passes":[{"username":"guest","hash":"stale","minutes":15,"expires_at":"2099-12-31T00:00:00Z"}]},"config":{"portal":{"gateway_enabled":true,"gateway_group":"edge","guest_pass":true,"guest_group":"visitors"},"site":{}}}`
	responses <- `{"version":3,"config":{"site":{"portal_passes":[{"username":"guest","hash":"new","minutes":30,"expires_at":"2099-12-31T00:00:00Z"}]}}}`
	close(responses)
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(<-responses))
	}))
	defer local.Close()
	src := NewSource(local.URL)
	var manager snapshot.Manager
	for v := int64(1); v <= 2; v++ {
		cfg, version, err := src.LoadConfig(t.Context())
		if err != nil || version != v || cfg.Site == nil || !cfg.Site.RadiusTTLSPAP || src.Settings() == nil || len(src.Settings().PortalPasses) != 0 {
			t.Fatalf("invalid settings at version %d: %v", v, err)
		}
		if err := manager.Load(version, cfg); err != nil {
			t.Fatal(err)
		}
		pass, ok := manager.Get().PortalPass("guest")
		if ok != (v == 1) || (ok && pass.Minutes != 45) {
			t.Fatalf("incorrect grant state at version %d", v)
		}
	}
	cfg, version, err := src.LoadConfig(t.Context())
	if err != nil || version != 3 || src.Settings() != nil || cfg.Site == nil || len(cfg.Site.PortalPasses) != 1 || cfg.Site.PortalPasses[0].Minutes != 30 {
		t.Fatal("snapshot with no legacy settings lost its config.site block")
	}
}
