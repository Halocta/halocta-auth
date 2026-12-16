package adminapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"halocta/internal/store"
)

type sponsorSettingsStore struct {
	*memStore
	portal json.RawMessage
}

func (st *sponsorSettingsStore) GetSetting(_ context.Context, section string) (json.RawMessage, error) {
	if section != "portal" {
		return nil, store.ErrNotFound
	}
	return st.portal, nil
}
func (st *sponsorSettingsStore) PutSetting(_ context.Context, _ string, v json.RawMessage) error {
	if strings.Contains(string(v), `"missing"`) {
		return store.ErrPortalSponsor
	}
	st.portal = v
	return nil
}

func TestPortalSponsorSettings(t *testing.T) {
	st := &sponsorSettingsStore{memStore: newMemStore(t)}
	st.admins["audit"] = AdminAccount{Username: "audit", Hash: st.admins["admin"].Hash, Role: "auditor"}
	ts := httptest.NewServer(NewServer(st, time.Hour, nil).Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	audit := login(t, ts, "audit", "password1")
	const path = "/v1/settings/portal"
	const valid = `{"gateway_enabled":true,"gateway_group":"edge","guest_group":"visitors","sponsor_users":["amy"],"sponsor_directory":[{"source":"corp","principal":"S-1-5-21-100-200-300-1001"}]}`
	for _, user := range []string{`""`, `"bad name"`, `"amy","amy"`, `"missing"`} {
		if code, out := call(t, ts, "PUT", path, admin, strings.Replace(valid, `"amy"`, user, 1)); code != 400 {
			t.Errorf("bad user %s: %d %s", user, code, out)
		}
	}
	if code, _ := call(t, ts, "PUT", path, audit, valid); code != 403 {
		t.Fatal(code)
	}
	if code, out := call(t, ts, "PUT", path, admin, valid); code != 200 {
		t.Fatal(code, out)
	}
	if code, out := call(t, ts, "GET", path, "", ""); code != 401 {
		t.Fatal(code, out)
	}
	if code, out := call(t, ts, "GET", path, audit, ""); code != 200 || strings.Contains(out, "amy") || strings.Contains(out, "sponsor_users") || strings.Contains(out, "sponsor_directory") || strings.Contains(out, "S-1-5-") || !strings.Contains(out, "visitors") {
		t.Fatal(code, out)
	}
	if code, out := call(t, ts, "GET", path, admin, ""); code != 200 || !strings.Contains(out, `"sponsor_users":["amy"]`) || !strings.Contains(out, `"sponsor_directory":[{"source":"corp","principal":"S-1-5-21-100-200-300-1001"}]`) {
		t.Fatal(code, out)
	}
	const profile = `{"portal_name":"Training","portal_path":"training","source_networks":["192.0.2.0/24"],"guest_registration":"approval","guest_group":"visitors","sponsor_users":["amy"],"sponsor_directory":[{"source":"corp","principal":"S-1-5-21-100-200-300-1001"}]}`
	const collection = `{"gateway_enabled":true,"gateway_group":"edge","password":true,"portals":[` + profile + `]}`
	for _, invalid := range []string{
		strings.Replace(collection, `"sponsor_users"`, `"sponsor_group":" gUeSt ","sponsorGuestGroups":{},"sponsor_users"`, 1),
		strings.Replace(collection, `"password":true`, `"password":true,"guest_group":"external","sponsor_group":"VISITORS"`, 1),
		strings.Replace(collection, "training", "default", 1),
		strings.Replace(collection, "192.0.2.0", "192.0.2.1", 1),
		strings.Replace(collection, "amy", "missing", 1),
		strings.Replace(collection, profile, profile+","+`{"portal_name":"Other","portal_path":"training","password":true}`, 1),
		strings.Replace(collection, profile, profile+","+`{"portal_name":"Other","portal_path":"other","source_networks":["192.0.2.0/24"],"password":true}`, 1),
	} {
		if code, _ := call(t, ts, "PUT", path, admin, invalid); code != 400 {
			t.Errorf("invalid portal assignment accepted: %d", code)
		}
	}
	if code, out := call(t, ts, "PUT", path, admin, collection); code != 200 {
		t.Fatal(code, out)
	}
	if code, out := call(t, ts, "GET", path, audit, ""); code != 200 || !strings.Contains(out, "training") || strings.Contains(out, "sponsor_users") || strings.Contains(out, "sponsor_directory") || strings.Contains(out, "amy") || strings.Contains(out, "S-1-5-") {
		t.Fatal("auditor received incorrect portal settings", code, out)
	}
	if code, out := call(t, ts, "GET", path, admin, ""); code != 200 || !strings.Contains(out, "training") || !strings.Contains(out, "amy") || !strings.Contains(out, "S-1-5-") {
		t.Fatal("portal sponsors were lost", code, out)
	}
}
