package adminapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/portalingress"
	"halocta/internal/sidecar"
	"halocta/internal/store"
)

type deliveryStore struct {
	*distMem
	backup json.RawMessage
}

func (m *deliveryStore) PortalApps(_ context.Context, site string) (map[string]model.PortalApp, error) {
	if site != "east" {
		return nil, store.ErrNotFound
	}
	return map[string]model.PortalApp{"wecom": {ClientID: "wx"}, "teams": {ClientID: "ms"}}, nil
}
func (*deliveryStore) SavePortalApp(context.Context, string, string, model.PortalApp) error {
	return nil
}
func (m *deliveryStore) GetSetting(_ context.Context, section string) (json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if section != "backup" || m.backup == nil {
		return nil, store.ErrNotFound
	}
	return m.backup, nil
}
func (m *deliveryStore) PutSetting(_ context.Context, section string, data json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if section != "backup" {
		return store.ErrNotFound
	}
	m.backup = data
	return nil
}
func (*deliveryStore) ProtectBackupFile(_ context.Context, data []byte) ([]byte, error) {
	return data, nil
}
func (m *deliveryStore) ImportConfig(_ context.Context, cfg model.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	return nil
}

func testDelivery(t *testing.T) (*httptest.Server, *Server, *deliveryStore) {
	t.Helper()
	d := &deliveryStore{distMem: &distMem{memStore: newMemStore(t), sites: map[string]store.Site{}, nodes: map[string]*distMemNode{}}}
	d.admins["audit"] = AdminAccount{Username: "audit", Hash: d.admins["admin"].Hash, Role: "auditor"}
	d.cfg.Portal = &model.PortalSettings{GatewayEnabled: true, GatewayDevices: []string{"a", "b"}, WeCom: true, Teams: true, ExternalApproval: true, GuestGroup: "Guests"}
	for i, name := range []string{"east", "west"} {
		d.sites[name] = store.Site{Name: name}
		d.nodes[name] = &distMemNode{Node: store.Node{Site: name, ID: name, Enrolled: true, Services: []string{"radius"}}, tokenHash: tokenHash(name + "-token")}
		d.cfg.Devices = append(d.cfg.Devices, model.Device{Name: []string{"a", "b"}[i], IP: []string{"192.0.2.1", "192.0.2.2"}[i], Site: name, RadiusSecret: "existing-device-secret"})
	}
	api := NewServer(d, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	return ts, api, d
}

func TestGenericGatewaySiteApps(t *testing.T) {
	ts, _, d := testDelivery(t)
	for _, tc := range []struct {
		radius, teams bool
		count         int
	}{{true, true, 2}, {true, false, 1}, {false, true, 0}} {
		d.mu.Lock()
		d.cfg.Portal.Teams = tc.teams
		if !tc.radius {
			d.nodes["east"].Services = []string{"tacacs"}
		}
		d.mu.Unlock()
		status, raw := call(t, ts, "GET", "/v1/node/config", "east-token", "")
		var n nodeSnapshot
		if status != 200 || json.Unmarshal([]byte(raw), &n) != nil || n.Config.Site == nil || len(n.Config.Site.PortalApps) != tc.count {
			t.Fatalf("gateway distribution status=%d expected apps=%d", status, tc.count)
		}
	}
}

func TestMultiSitePortalBundle(t *testing.T) {
	ts, _, _ := testDelivery(t)
	admin := login(t, ts, "admin", "password1")
	audit := login(t, ts, "audit", "password1")
	const path = "/v1/portal/deployment"
	const body = `{"origin":"https://guest.example.test","sites":[
 {"site":"east","node":"east","upstream":"https://east.lan:8843","gateways":[{"id":"e1","device":"a","nas":"192.0.2.1","subnet":"10.10.1.0/24"}]},
 {"site":"west","node":"west","upstream":"https://west.lan:8843","gateways":[{"id":"w1","device":"b","nas":"192.0.2.2","subnet":"10.10.2.0/24"}]}]}`
	if status, _ := call(t, ts, "POST", path, audit, body); status != 403 {
		t.Fatal(status)
	}
	for _, bad := range []string{strings.Replace(body, "w1", "e1", 1), strings.Replace(body, "10.10.2.0", "10.10.2.1", 1),
		strings.Replace(body, `"node":"east"`, `"node":"west"`, 1), strings.Replace(body, "192.0.2.2", "192.0.2.1", 1), strings.Replace(body, "w1", "../other", 1)} {
		if status, _ := call(t, ts, "POST", path, admin, bad); status != 400 {
			t.Fatalf("invalid plan accepted, status %d", status)
		}
	}
	keys := map[string]bool{}
	for run := 0; run < 2; run++ {
		status, data := call(t, ts, "POST", path, admin, body)
		if status != 200 {
			t.Fatal(status)
		}
		z, err := zip.NewReader(bytes.NewReader([]byte(data)), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		files := map[string][]byte{}
		for _, f := range z.File {
			r, err := f.Open()
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(r)
			r.Close()
			if err != nil || f.Mode().Perm() != 0600 || bytes.Contains(b, []byte("existing-device-secret")) {
				t.Fatal("unsafe archive", f.Name)
			}
			files[f.Name] = b
		}
		var cfg portalingress.Config
		if err := json.Unmarshal(files["portal-ingress.json"], &cfg); err != nil || len(cfg.Sites) != 2 {
			t.Fatal("invalid ingress")
		}
		if _, err := portalingress.New(cfg, nil); err != nil {
			t.Fatal(err)
		}
		for _, route := range cfg.Sites {
			var c sidecar.PortalConfig
			dir := "sites/" + route.ID + "/"
			if json.Unmarshal(files[dir+"portal.json"], &c) != nil || c.IngressSite != route.ID || c.Listen != ":8843" || c.Origin != cfg.Origin || len(c.Gateways) != 1 {
				t.Fatal("invalid site config")
			}
			if _, err := sidecar.NewPortal(c, sidecar.Deps{}); err != nil {
				t.Fatal(err)
			}
			g := c.Gateways[0]
			if g.ID != route.Gateways[0] || string(files["gateways/"+g.ID+"/gateway.key"]) != g.Key+"\n" || string(files[dir+"approval.key"]) != c.ApprovalKey+"\n" {
				t.Fatal("mismatched keys")
			}
			for _, key := range []string{g.Key, c.ApprovalKey} {
				if key == "" || keys[key] {
					t.Fatal("key reuse")
				}
				keys[key] = true
			}
		}
	}
}

func TestScheduledBackupExportAndRestore(t *testing.T) {
	ts, api, db := testDelivery(t)
	admin := login(t, ts, "admin", "password1")
	audit := login(t, ts, "audit", "password1")
	const path = "/v1/settings/backup"
	for _, bad := range []string{`{"enabled":true,"hour":24,"keep":2}`, `{"enabled":true,"hour":1,"keep":0}`, `{"enabled":true,"hour":1}`, `{"enabled":true,"hour":2,"keep":366}`, `{"enabled":true,"hour":2,"keep":7,"dir":"/"}`} {
		if status, _ := call(t, ts, "PUT", path, admin, bad); status != 400 {
			t.Fatal("invalid schedule", status)
		}
	}
	const valid = `{"enabled":true,"hour":1,"keep":1}`
	if status, _ := call(t, ts, "PUT", path, audit, valid); status != 403 {
		t.Fatal(status)
	}
	if status, _ := call(t, ts, "PUT", path, admin, valid); status != 200 {
		t.Fatal(status)
	}
	api.backupDir = t.TempDir()
	for _, name := range []string{"halocta-scheduled-20260101.hcb", "halocta-config-20260101.json"} {
		if err := os.WriteFile(filepath.Join(api.backupDir, name), []byte("old"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 1, 3, 1, 2, 0, 0, time.Local)
	run := func(at time.Time, want bool) {
		t.Helper()
		done, err := api.scheduledBackup(context.Background(), db, at)
		if err != nil || done != want {
			t.Fatalf("ran=%v error=%v", done, err)
		}
	}
	run(now.Add(-time.Hour), false)
	run(now, true)
	file := filepath.Join(api.backupDir, "halocta-scheduled-20260103.json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc configBackupDocument
	if json.Unmarshal(data, &doc) != nil || doc.ExportedAt.IsZero() || doc.Version < 1 || len(doc.Config.Devices) != 2 {
		t.Fatal("unexpected backup")
	}
	run(now.Add(time.Minute), true)
	same, err := os.ReadFile(file)
	if err != nil || !bytes.Equal(same, data) {
		t.Fatal("same day backup unexpectedly replaced")
	}
	entries, err := os.ReadDir(api.backupDir)
	if err != nil || len(entries) != 2 || entries[0].Name() != "halocta-config-20260101.json" {
		t.Fatal("unexpected retention")
	}
	if status, _ := call(t, ts, "POST", "/v1/import", admin, string(data)); status != 200 {
		t.Fatal("device-only restore", status)
	}
	if status, _ := call(t, ts, "POST", "/v1/import", admin, `{"config":{"devices":[{"name":"test"}]}}`); status != 400 {
		t.Fatal("partial document", status)
	}
}
