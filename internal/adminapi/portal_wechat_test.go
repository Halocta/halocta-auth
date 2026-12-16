package adminapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"halocta/internal/model"
)

type weChatSiteStore struct {
	*deliveryStore
	app model.PortalApp
}

func (st *weChatSiteStore) SavePortalApp(_ context.Context, _, _ string, app model.PortalApp) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.app = app
	return nil
}

func (st *weChatSiteStore) PortalApps(ctx context.Context, site string) (map[string]model.PortalApp, error) {
	apps, err := st.deliveryStore.PortalApps(ctx, site)
	if err == nil {
		st.mu.Lock()
		apps["wechat"] = st.app
		st.mu.Unlock()
	}
	return apps, err
}

func TestPortalWeChatSiteApplication(t *testing.T) {
	ts, api, d := testDelivery(t)
	api.Store = &weChatSiteStore{deliveryStore: d}
	admin := login(t, ts, "admin", "password1")
	const path = "/v1/sites/east/portal-apps"
	for _, bad := range []string{
		`{"client_id":"wx1234","secret":"invalid"}`,
		`{"client_id":"wx0123456789abcdeg","secret":"invalid"}`,
		`{"organization":"wwCorp","client_id":"wx0123456789abcdef","secret":"invalid"}`,
		`{"client_id":"wx0123456789abcdef","secret":"invalid\nsecret"}`,
	} {
		if status, _ := call(t, ts, "PUT", path+"/wechat", admin, bad); status != 400 {
			t.Fatalf("invalid website application returned %d", status)
		}
	}
	const body = `{"organization":"","client_id":"wx0123456789abcdef","secret":"website-secret"}`
	if status, raw := call(t, ts, "PUT", path+"/wechat", admin, body); status != 200 || strings.Contains(raw, "website-secret") {
		t.Fatalf("website application save failed or leaked a secret (%d)", status)
	}
	status, raw := call(t, ts, "GET", path, admin, "")
	var apps map[string]portalAppView
	if status != 200 || strings.Contains(raw, "website-secret") || json.Unmarshal([]byte(raw), &apps) != nil ||
		!apps["wechat"].HasSecret || apps["wechat"].Organization != "" || apps["wechat"].ClientID != "wx0123456789abcdef" {
		t.Fatal("unexpected management view of application")
	}
	for _, tc := range []struct {
		wechat, wecomLogin, wecom, radius bool
		want                              string
	}{
		{true, false, false, true, "wechat"},
		{false, true, false, true, "wecom"},
		{false, false, true, true, "wecom"},
		{true, true, true, false, ""},
	} {
		d.mu.Lock()
		ps := d.cfg.Portal
		ps.WeChat, ps.WeComLogin, ps.WeCom, ps.Teams = tc.wechat, tc.wecomLogin, tc.wecom, false
		if !tc.radius {
			d.nodes["east"].Services = []string{"tacacs"}
		}
		d.mu.Unlock()
		status, raw = call(t, ts, "GET", "/v1/node/config", "east-token", "")
		var snapshot nodeSnapshot
		if status != 200 || json.Unmarshal([]byte(raw), &snapshot) != nil || snapshot.Config.Site == nil {
			t.Fatalf("cannot load application snapshot (%d)", status)
		}
		delivered := snapshot.Config.Site.PortalApps
		if (tc.want == "" && len(delivered) != 0) || (tc.want != "" && (len(delivered) != 1 || delivered[tc.want].ClientID == "")) ||
			strings.Contains(raw, "website-secret") != (tc.want == "wechat") {
			t.Fatalf("wrong provider credentials for %+v", tc)
		}
	}
}
