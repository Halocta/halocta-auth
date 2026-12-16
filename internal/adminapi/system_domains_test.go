package adminapi

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type domainStore struct {
	*memStore
	saved  json.RawMessage
	portal json.RawMessage
	leaf   string
}

func (d *domainStore) GetSetting(_ context.Context, section string) (json.RawMessage, error) {
	if section == "portal" && d.portal != nil {
		return d.portal, nil
	}
	if section != domainSection || d.saved == nil {
		return nil, store.ErrNotFound
	}
	return d.saved, nil
}
func (d *domainStore) PutSetting(_ context.Context, section string, value json.RawMessage) error {
	if section == "portal" {
		d.portal = value
		return nil
	}
	if section != domainSection {
		return store.ErrNotFound
	}
	d.saved = value
	return nil
}
func (d *domainStore) SSOIssuer(context.Context) (string, error) {
	return "https://SSO.example:443/employee/oidc", nil
}
func (*domainStore) SetSSOIssuer(context.Context, string) error                      { return nil }
func (*domainStore) SSOApplications(context.Context) ([]model.SSOApplication, error) { return nil, nil }
func (*domainStore) SaveSSOApplication(context.Context, model.SSOApplication, string) error {
	return nil
}
func (*domainStore) RotateSSOSecret(context.Context, string, string) error { return nil }
func (d *domainStore) ManagementHTTPSLeaf(context.Context) (string, error) { return d.leaf, nil }

func TestPortalDomainAssignments(t *testing.T) {
	db := &domainStore{memStore: newMemStore(t)}
	s := NewServer(db, time.Hour, nil)
	s.NativeRelease.Management = "https://Console.Example:8443/"
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	const path = "/v1/settings/portal"
	const domains = "/v1/system/domains"
	const provider = "/v1/sso/provider"
	const input = `{"portal_origin":"https://Lobby.Example:443","portals":[{"portal_name":"Office","portal_path":"office","portal_origin":"https://Office.Local:8843","disabled":true},{"portal_name":"Default network","portal_path":"network2"}]}`
	if code, raw := call(t, ts, "PUT", domains, admin, `{"guest_origin":"guest.example:443"}`); code != 200 {
		t.Fatal(code, raw)
	}
	for _, bad := range []string{"https://console.Example:8443", "https://SSO.example:443", "https://GUEST.EXAMPLE",
		"https://lobby.example", "https://invalid.example/path", "http://invalid.example", "https://192.0.2.15"} {
		body := strings.Replace(input, "https://Office.Local:8843", bad, 1)
		if code, _ := call(t, ts, "PUT", path, admin, body); code != 400 || db.portal != nil {
			t.Errorf("accepted %q with %d", bad, code)
		}
	}
	if code, raw := call(t, ts, "PUT", path, admin, input); code != 200 {
		t.Fatal(code, raw)
	}
	var settings model.PortalSettings
	if err := json.Unmarshal(db.portal, &settings); err != nil || settings.PortalOrigin != "https://lobby.example" ||
		len(settings.Portals) != 2 || settings.Portals[0].PortalOrigin != "https://office.local:8843" || settings.Portals[1].PortalOrigin != "" {
		t.Fatalf("unexpected portal origins %s", db.portal)
	}
	for _, host := range []string{"LOBBY.example:443", "Office.Local:8843"} {
		if code, raw := call(t, ts, "PUT", domains, admin, `{"guest_origin":"`+host+`"}`); code != 400 || !strings.Contains(raw, "独立域名") {
			t.Errorf("shared origin conflict returned %d %s", code, raw)
		}
		if code, raw := call(t, ts, "PUT", provider, admin, `{"public_domain":"`+host+`"}`); code != 400 || !strings.Contains(raw, "独立域名") {
			t.Errorf("employee origin conflict returned %d %s", code, raw)
		}
	}
	if code, raw := call(t, ts, "PUT", domains, admin, `{"guest_origin":"office.local"}`); code != 200 {
		t.Fatal("separate ports must be allowed", code, raw)
	}
	if code, raw := call(t, ts, "PUT", path, admin, `{}`); code != 200 {
		t.Fatal(code, raw)
	}
	if code, raw := call(t, ts, "PUT", domains, admin, `{"guest_origin":"lobby.example"}`); code != 200 {
		t.Fatal("clearing an alias should release its origin", code, raw)
	}
}

func TestPortalDomainConcurrentAssignment(t *testing.T) {
	db := &domainStore{memStore: newMemStore(t)}
	handler := NewServer(db, time.Hour, nil).Handler()
	ts := httptest.NewServer(handler)
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	start, result := make(chan struct{}), make(chan int, 2)
	for path, body := range map[string]string{
		"/v1/settings/portal": `{"portal_origin":"https://office.local"}`,
		"/v1/system/domains":  `{"guest_origin":"office.local:443"}`,
	} {
		go func() {
			req := httptest.NewRequest("PUT", path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+admin)
			w := httptest.NewRecorder()
			<-start
			handler.ServeHTTP(w, req)
			result <- w.Code
		}()
	}
	close(start)
	first, second := <-result, <-result
	if !(first == 200 && second == 400 || first == 400 && second == 200) {
		t.Fatalf("expected only one owner of office.local, got %d and %d", first, second)
	}
}

func TestSystemDomains(t *testing.T) {
	t.Setenv("HALOCTA_SSO_ISSUER", "https://fallback.example/employee/oidc")
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	leaf := server.Certificate()
	db := &domainStore{memStore: newMemStore(t), leaf: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))}
	db.admins["audit"] = AdminAccount{Username: "audit", Hash: db.admins["admin"].Hash, Role: "auditor"}
	s := NewServer(db, time.Hour, nil)
	s.NativeRelease.Management = "https://Console.Example:8443/"
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	view := login(t, ts, "audit", "password1")
	const path = "/v1/system/domains"
	if code, _ := call(t, ts, "GET", path, "", ""); code != 401 {
		t.Fatal(code)
	}
	if code, out := call(t, ts, "GET", path, admin, ""); code != 200 || !strings.Contains(out, "https://console.example:8443") || !strings.Contains(out, "https://sso.example") || !strings.Contains(out, leaf.DNSNames[0]) || strings.Contains(out, "CERTIFICATE") || strings.Contains(out, "fallback.example") {
		t.Fatal(code, out)
	}
	if code, out := call(t, ts, "GET", path, view, ""); code != 200 || strings.Contains(out, "employee_origin") || strings.Contains(out, "certificate_names") {
		t.Fatal(code, out)
	}
	const valid = `{"guest_origin":"Guests.Example:443/"}`
	if code, _ := call(t, ts, "PUT", path, view, valid); code != 403 {
		t.Fatal(code)
	}
	for _, raw := range []string{"null", "{}", `{"guest_origin":"http://guest.test"}`, `{"guest_origin":"https://CONSOLE.example:8443"}`, `{"guest_origin":"sso.example:443"}`, `{"guest_origin":"localhost"}`, `{"guest_origin":"https://guest.test/a"}`, `{"guest_origin":"https://user:pw@bad.example"}`, `{"guest_origin":"https://guest.test:65536"}`, `{"guest_origin":"","management_origin":"https://wrong.example"}`, valid + "{}"} {
		if code, _ := call(t, ts, "PUT", path, admin, raw); code != 400 {
			t.Errorf("accepted %s with %d", raw, code)
		}
	}
	if code, _ := call(t, ts, "PUT", path, admin, valid); code != 200 {
		t.Fatal(code)
	}
	if code, out := call(t, ts, "GET", path, admin, ""); code != 200 || !strings.Contains(out, `"guest_origin":"https://guests.example"`) {
		t.Fatal(code, out)
	}
	for _, host := range []string{"guests.example:443", "CONSOLE.example:8443"} {
		if code, out := call(t, ts, "PUT", "/v1/sso/provider", admin, `{"public_domain":"`+host+`"}`); code != 400 {
			t.Fatal(code, out)
		}
	}
	if code, out := call(t, ts, "PUT", "/v1/sso/provider", admin, `{"public_domain":"id.example:9443"}`); code != 200 {
		t.Fatal(code, out)
	}
	if code, out := call(t, ts, "PUT", path, admin, `{"guest_origin":""}`); code != 200 || strings.Contains(out, "guest_origin") {
		t.Fatal(code, out)
	}
	for _, plan := range []string{
		`{"origin":"https://console.example:8443"}`,
		`{"origin":"https://SSO.example.:443"}`,
		`{"origin":"https://guest.example","devices":[{"controller_origin":"https://sso.example"}]}`,
		`{"origin":"https://guest.example","devices":[{"mode":"external","login_origin":"https://SSO.example:443"}]}`,
		`{"origin":"https://guest.example","devices":[{"mode":"external","login_origin":"https://CONSOLE.example:8443"}]}`,
		`{"sites":[{"upstream":"https://Console.example:8443"}]}`,
	} {
		if code, out := call(t, ts, "POST", "/v1/portal/deployment", admin, plan); code != 400 || !strings.Contains(out, "管理台") {
			t.Errorf("plan %s returned %d %s", plan, code, out)
		}
	}
}
