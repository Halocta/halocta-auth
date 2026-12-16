package adminapi

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type testDHCPStore struct{ *memStore }

func (d testDHCPStore) SiteDHCP(context.Context, string) (model.DHCPConfig, error) {
	return model.DHCPConfig{Networks: []model.DHCPNetwork{}}, nil
}
func (d testDHCPStore) SaveSiteDHCP(_ context.Context, _ string, c model.DHCPConfig) (model.DHCPConfig, error) {
	if c.Revision != 0 {
		return c, store.ErrDHCPRevision
	}
	return c, nil
}
func (d testDHCPStore) NodeDHCP(context.Context, string, string) (model.DHCPConfig, error) {
	return model.DHCPConfig{}, store.ErrNotFound
}
func (d testDHCPStore) SiteDHCPLeases(context.Context, string, string, int, int) (store.DHCPLeasePage, error) {
	return store.DHCPLeasePage{}, nil
}
func (d testDHCPStore) DHCPObservations(context.Context, string, string, string, int, int) (store.DHCPObservationPage, error) {
	return store.DHCPObservationPage{Observations: []model.DHCPObservation{}}, nil
}

func TestDHCPAdminAccess(t *testing.T) {
	db := testDHCPStore{newMemStore(t)}
	db.admins["viewer"] = AdminAccount{Username: "viewer", Hash: db.admins["admin"].Hash, Role: "auditor"}
	s := httptest.NewServer(NewServer(db, time.Hour, nil).Handler())
	t.Cleanup(s.Close)
	admin, viewer := login(t, s, "admin", "password1"), login(t, s, "viewer", "password1")
	const path = "/v1/sites/branch/dhcp"
	for _, tc := range []struct {
		method, path, token, body string
		code                      int
	}{
		{"GET", path, "", "", 401}, {"GET", path, viewer, "", 200}, {"PUT", path, viewer, `{"revision":0,"networks":[]}`, 403},
		{"PUT", path, admin, `{"networks":[]}`, 400}, {"PUT", path, admin, `{"revision":0}`, 400},
		{"PUT", path, admin, `{"revision":1,"networks":[]}`, 409}, {"PUT", path, admin, `{"revision":0,"networks":[]}`, 200},
		{"GET", path + "/observations?limit=0", admin, "", 400}, {"GET", path + "/observations?limit=10", viewer, "", 200},
		{"GET", path + "/leases?network=office", viewer, "", 200}, {"GET", path + "/leases?network=office", "", "", 401}, {"GET", path + "/leases?limit=0", admin, "", 400},
		{"GET", "/v1/node/dhcp", "", "", 401},
	} {
		if got, body := call(t, s, tc.method, tc.path, tc.token, tc.body); got != tc.code {
			t.Fatalf("%s %s: got %d want %d: %s", tc.method, tc.path, got, tc.code, body)
		}
	}
}
