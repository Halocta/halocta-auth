package adminapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/sitenode"
	"halocta/internal/store"
)

func TestPortalLoginGroupSettingsAndPreview(t *testing.T) {
	st := &sponsorSettingsStore{memStore: newMemStore(t)}
	if err := st.UpsertGroup(t.Context(), "user", store.GroupRecord{Name: "private-class"}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(NewServer(st, time.Hour, nil).Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	const path = "/v1/settings/portal"
	const flow = `"login_groups":["private-class"],"guest_minutes":43200,"signup_minutes":43200,"byod_minutes":43200,"access_until":"2031-06-01T18:00:00+08:00"`
	const valid = `{"gateway_enabled":true,"gateway_group":"edge","password":true,"portals":[{"portal_path":"training","portal_name":"Training","password":true,"guest_group":"visitors","byod_group":"staff",` + flow + `}]}`
	for _, invalid := range []string{
		strings.Replace(valid, "private-class", "unknown", 1),
		strings.Replace(valid, "private-class", "", 1),
		strings.Replace(valid, "private-class", `private-class","private-class`, 1),
		strings.Replace(valid, "43200", "43201", 1),
		strings.Replace(valid, "43200", "-1", 1),
		strings.Replace(valid, "+08:00", "", 1),
		strings.Replace(valid, "+08:00", "+24:00", 1),
	} {
		if code, body := call(t, ts, "PUT", path, admin, invalid); code != 400 {
			t.Fatalf("invalid login or duration settings: %d %s", code, body)
		}
	}
	for _, payload := range []string{valid, strings.ReplaceAll(valid, `"password":true,"guest_group"`, `"password":false,"guest_group"`)} {
		if code, body := call(t, ts, "PUT", path, admin, payload); code != 200 {
			t.Fatal(code, body)
		}
		if code, body := call(t, ts, "GET", path, admin, ""); code != 200 || !strings.Contains(body, `"login_groups":["private-class"]`) ||
			!strings.Contains(body, `"signup_minutes":43200`) || !strings.Contains(body, `"access_until":"2031-06-01T18:00:00+08:00"`) {
			t.Fatalf("lost group selection or account validity on save: %d %s", code, body)
		}
	}
	for _, until := range []string{`"2001-02-03T04:05:00Z"`, `null`, `"2099-06-01T10:00:00Z"`} {
		payload := strings.Replace(valid, `"2031-06-01T18:00:00+08:00"`, until, 1)
		if code, body := call(t, ts, "PUT", path, admin, payload); code != 200 {
			t.Fatalf("could not preserve or change an expired deadline: %d %s", code, body)
		}
	}
	const preview = `{"state":"pending","methods":{"password":true,` + flow + `}}`
	const previewURL = "/v1/portal/page-preview"
	if code, body := call(t, ts, "POST", previewURL, admin, preview); code != 200 || strings.Contains(body, "private-class") || !strings.Contains(body, "43200") {
		t.Fatalf("preview did not preserve duration or exposed a group: %d", code)
	}
	if code, _ := call(t, ts, "POST", previewURL, admin, strings.ReplaceAll(preview, "43200", "43201")); code != 400 {
		t.Fatal("preview allowed more than 30 days")
	}
}

func TestPortalLoginGroupsNodeDistribution(t *testing.T) {
	ts, d := newDistServer(t)
	d.cfg.UserGroups = []model.UserGroup{{Name: "staff"}}
	cutoff := time.Date(2099, 12, 15, 10, 0, 0, 0, time.UTC)
	d.cfg.Portal = &model.PortalSettings{
		GatewayEnabled: true, GatewayGroup: "edge", Password: true, LoginGroups: []string{"staff"},
		GuestRegistration: "self", GuestGroup: "guests", GuestMinutes: 43200,
		Portals: []model.PortalSettings{
			{PortalName: "Private", PortalPath: "private", Password: true, LoginGroups: []string{"staff"}},
			{PortalName: "Training", PortalPath: "training", GuestGroup: "guests", SignupMinutes: 10080, BYODGroup: "staff", BYODMinutes: 2880, AccessUntil: &cutoff},
		},
	}
	admin := login(t, ts, "admin", "password1")
	if code, body := call(t, ts, "POST", "/v1/sites", admin, `{"name":"office"}`); code != 201 {
		t.Fatal(code, body)
	}
	node := enrolledNode(t, ts, admin, "office-1", "office")
	body := mustGet(t, ts, "/v1/node/config?wait=0", node)
	var legacy struct{ Config model.Config }
	if err := json.Unmarshal([]byte(body), &legacy); err != nil {
		t.Fatal(err)
	}
	p := legacy.Config.Portal
	if p == nil || p.Validate() != nil || p.Password || p.Disabled || p.GuestMinutes != 1440 || !p.Portals[0].Disabled ||
		!p.Portals[1].Disabled || p.Portals[1].SignupMinutes != 1440 || p.Portals[1].BYODMinutes != 1440 {
		t.Fatal("legacy node could not safely load the restricted portal and the unaffected methods")
	}
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	defer local.Close()
	cfg, _, err := sitenode.NewSource(local.URL).LoadConfig(t.Context())
	if err != nil || !reflect.DeepEqual(cfg.Portal, d.cfg.Portal) || !reflect.DeepEqual(cfg.UserGroups, d.cfg.UserGroups) ||
		!cfg.Portal.Password || cfg.Portal.Portals[0].Disabled || cfg.Portal.GuestMinutes != 43200 {
		t.Fatalf("current node did not restore the exact per-portal controls: %v", err)
	}
}
