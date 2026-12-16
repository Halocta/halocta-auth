package adminapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"halocta/internal/model"
	"halocta/internal/sitenode"
	"halocta/internal/snapshot"
	"halocta/internal/store"
)

type profileAppsStore struct {
	*deliveryStore
	apps map[string]model.PortalApp
}

func (st *profileAppsStore) GetSetting(ctx context.Context, section string) (json.RawMessage, error) {
	if section != "portal" {
		return st.deliveryStore.GetSetting(ctx, section)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	return json.Marshal(st.cfg.Portal)
}
func (st *profileAppsStore) PortalProfileApps(_ context.Context, site string) (map[string]model.PortalApp, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	out := map[string]model.PortalApp{}
	for k, a := range st.apps {
		if key, ok := strings.CutPrefix(k, site+"/"); ok {
			out[key] = a
		}
	}
	return out, nil
}
func (st *profileAppsStore) SavePortalProfileApp(_ context.Context, site, scope, provider string, app model.PortalApp) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	key := site + "/" + model.PortalAppKey(scope, provider)
	if app.Secret == "" {
		if st.apps[key].ClientID != app.ClientID {
			return store.ErrPortalSecretRequired
		}
		return nil
	}
	st.apps[key] = app
	return nil
}

func TestPortalProfileApplicationLifecycle(t *testing.T) {
	ts, s, d := testDelivery(t)
	const a = "aaaabbbbccccdddd0000111122223333"
	const b = "ffffeeee111122223333444455556666"
	s.Store = &profileAppsStore{d, map[string]model.PortalApp{}}
	d.cfg.Portal.WeCom, d.cfg.Portal.Teams = false, false
	d.cfg.Portal.Portals = []model.PortalSettings{
		{AppScope: a, PortalName: "Training", PortalPath: "training", GuestGroup: "Guests", WeChat: true},
		{AppScope: b, PortalName: "Sales", PortalPath: "sales", GuestGroup: "Guests", WeChat: true, Disabled: true},
	}
	admin := login(t, ts, "admin", "password1")
	const path = "/v1/sites/east/portal-apps"
	const appA = `{"client_id":"wx1111111111111111","secret":"credential-A"}`
	const appB = `{"client_id":"wx2222222222222222","secret":"credential-B"}`
	api := func(method, target, body string, status int) string {
		t.Helper()
		got, raw := call(t, ts, method, target, admin, body)
		if got != status || strings.Contains(raw, "credential-") {
			t.Fatalf("application response status %d, want %d, or credential disclosure", got, status)
		}
		return raw
	}
	for _, bad := range []string{"?portal=", "?portal=training", "?portal=" + a + "&portal=" + b, "?portal=" + a + ";bad", "?profile=" + b} {
		api("PUT", path+"/wechat"+bad, appA, 400)
	}
	api("PUT", path+"/wechat?portal="+a, appA, 200)
	api("PUT", path+"/wechat?portal="+b, `{"client_id":"wx1111111111111111"}`, 400)
	api("PUT", path+"/wechat?portal="+b, appB, 200)
	api("PUT", path+"/wecom?portal="+a, `{"organization":"corp","client_id":"123","secret":"credential-unused"}`, 200)
	if strings.Contains(api("GET", path, "", 200), "wx11111") || strings.Contains(api("GET", "/v1/sites/west/portal-apps?portal="+a, "", 200), "wx11111") {
		t.Fatal("profile apps escaped portal or site")
	}
	if raw := api("GET", path+"?portal="+a, "", 200); !strings.Contains(raw, "wx11111") || strings.Contains(raw, "wx22222") {
		t.Fatal("wrong credentials in management view")
	}
	status, raw := call(t, ts, "GET", "/v1/node/config", "east-token", "")
	var envelope nodeSnapshot
	if status != 200 || json.Unmarshal([]byte(raw), &envelope) != nil || envelope.Config.Site == nil {
		t.Fatal("invalid snapshot")
	}
	apps := envelope.Config.Site.PortalApps
	if len(apps) != 1 || apps[model.PortalAppKey(a, "wechat")].Secret != "credential-A" || strings.Count(raw, "credential-") != 1 {
		t.Fatal("inactive or duplicated provider in snapshot")
	}
	// Feed the exact response through the reader used by the site daemon.
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(raw)) }))
	defer local.Close()
	src := sitenode.NewSource(local.URL)
	cfg, version, err := src.LoadConfig(t.Context())
	if err != nil || cfg.Site == nil || src.Settings() == nil || len(src.Settings().PortalApps) != 0 {
		t.Fatal("unexpected site inventory")
	}
	var manager snapshot.Manager
	if err := manager.Load(version, cfg); err != nil {
		t.Fatal(err)
	}
	delivered := manager.Get().Site.PortalApps
	if len(delivered) != 1 || delivered[model.PortalAppKey(a, "wechat")].Secret != "credential-A" {
		t.Fatal("application lost during site policy merge")
	}
	d.mu.Lock()
	d.cfg.Portal.Portals = d.cfg.Portal.Portals[1:]
	d.mu.Unlock()
	api("GET", path+"?portal="+a, "", 404)
	api("PUT", path+"/wechat?portal="+a, appB, 404)
}
