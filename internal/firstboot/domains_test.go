package firstboot

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDomainSetup(t *testing.T) {
	var cfg launch
	if err := json.Unmarshal([]byte(`{"token":"secret","key":"private","storageFingerprint":"digest",
		"management_origin":"https://localhost:8443","employee_origin":"https://localhost:9443",
		"management_editable":true,"employee_uses_management_host":true}`), &cfg); err != nil {
		t.Fatal(err)
	}
	result := make(chan configuration, 1)
	handler := setupHandler(cfg, result)
	status := httptest.NewRecorder()
	handler.ServeHTTP(status, httptest.NewRequest("GET", "/v1/setup/status", nil))
	var response map[string]any
	if err := json.Unmarshal(status.Body.Bytes(), &response); err != nil || len(response) != 8 ||
		response["verify_token"] != true || response["redis_external_only"] != false ||
		response["phase"] != "setup" || response["management_origin"] != "https://localhost:8443" ||
		response["employee_origin"] != "https://localhost:9443" || response["management_editable"] != true ||
		response["employee_uses_management_host"] != true {
		t.Fatal(status.Body.String())
	}
	if _, err := time.Parse(time.RFC3339, response["server_time"].(string)); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path, token, site string
		code              int
	}{
		{"verify", "bad", "same-origin", 403}, {"verify", "secret", "cross-site", 403}, {"verify", "secret", "same-origin", 204},
		{"apply", "bad", "same-origin", 403}, {"apply", "secret", "cross-site", 403},
	} {
		req := httptest.NewRequest("POST", "/v1/setup/"+test.path, nil)
		req.Header.Set("X-Setup-Token", test.token)
		req.Header.Set("Sec-Fetch-Site", test.site)
		resp := httptest.NewRecorder()
		handler.ServeHTTP(resp, req)
		if resp.Code != test.code || strings.Contains(resp.Body.String(), cfg.Token) || len(result) != 0 {
			t.Fatalf("unexpected token verification %d: %s", resp.Code, resp.Body)
		}
	}
	apply := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/v1/setup/apply", strings.NewReader(body))
		r.Header.Set("X-Setup-Token", cfg.Token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	for _, body := range []string{
		`{"management_origin":"https://new.test"}`,
		`{"management_origin":"https://new.test:8443","guest_origin":"https://NEW.test:9443/"}`,
		`{"employee_origin":"https://LOCALHOST:8443/"}`,
		`{"employee_origin":"https://sso.test:443","guest_origin":"https://sso.test"}`,
		`{"guest_origin":"https://localhost"}`,
		`{"guest_origin":"http://guest.test"}`,
		`{"guest_origin":"https://127.0.0.1"}`,
		`{"employee_origin":"https://sso.test/employee"}`,
		`{"management_origin":"https://user:pass@test:8443"}`,
	} {
		w := apply(body)
		if w.Code != 422 || !strings.Contains(w.Body.String(), `"field":"domains"`) {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body.String())
		}
	}
	w := apply(`{"management_origin":"https://New.test:8443/","employee_origin":"https://Employee.test:443",
		"guest_origin":"https://Guest.test/","site":"global","description":"试点","admin":"admin",
		"password":"example-setup-password","postgres":{"mode":"managed"},"redis":{"mode":"managed"}}`)
	if w.Code != 202 {
		t.Fatalf("apply: %d %s", w.Code, w.Body.String())
	}
	got := <-result
	if got.ManagementOrigin != "https://new.test:8443" || got.EmployeeOrigin != "https://employee.test" || got.GuestOrigin != "https://guest.test" {
		t.Fatal("installer did not receive normalized origins")
	}
	if apply("{}").Code != 409 || len(result) != 0 {
		t.Fatal("duplicate initialization accepted")
	}
}

func TestRedisExternalOnly(t *testing.T) {
	var cfg launch
	if err := json.Unmarshal([]byte(`{"token":"setup-token","redis_external_only":true}`), &cfg); err != nil {
		t.Fatal(err)
	}
	result := make(chan configuration, 1)
	handler := setupHandler(cfg, result)
	status := httptest.NewRecorder()
	handler.ServeHTTP(status, httptest.NewRequest("GET", "/v1/setup/status", nil))
	if !strings.Contains(status.Body.String(), `"redis_external_only":true`) || strings.Contains(status.Body.String(), cfg.Token) {
		t.Fatal("invalid public setup capabilities")
	}
	// This local server only supplies a temporary trust anchor. Rejected
	// submissions must never reach Redis or consume the installation token.
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	cert := fixture.Certificate()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	external := endpoint{Mode: "external", Host: "127.0.0.1", Port: fixture.Listener.Addr().(*net.TCPAddr).Port, User: "acl-user", Password: "private-fixture", CA: ca}
	settings, err := external.tlsConfig()
	if err != nil || settings == nil || settings.InsecureSkipVerify || settings.MinVersion != tls.VersionTLS12 || settings.ServerName != external.Host {
		t.Fatal("external Redis requires verified TLS")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: settings.RootCAs, DNSName: settings.ServerName}); err != nil {
		t.Fatal("provided CA did not establish trust")
	}
	apply := func(redis endpoint) *httptest.ResponseRecorder {
		spec := submission{configuration: configuration{Site: "global", Description: "Test", Admin: "admin",
			Postgres: endpoint{Mode: "managed"}, Redis: redis}, Password: "example-setup-password"}
		raw, err := json.Marshal(spec)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/v1/setup/apply", strings.NewReader(string(raw)))
		req.Header.Set("X-Setup-Token", cfg.Token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	for _, host := range []string{"localhost", "cache.LocalHost", "127.0.0.1", "0.0.0.0", "::", "::1", "::ffff:127.0.0.1"} {
		local := external
		local.Host = host
		w := apply(local)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "回环") || len(result) != 0 {
			t.Fatalf("expected an editable address error for %s", host)
		}
	}
	mixed := external
	mixed.CA += "-----BEGIN PRIVATE KEY-----\n"
	bad := external
	bad.CA = "invalid-ca"
	for _, redis := range []endpoint{{Mode: "managed"}, {}, bad, mixed} {
		w := apply(redis)
		var failure map[string]string
		if w.Code != http.StatusUnprocessableEntity || json.Unmarshal(w.Body.Bytes(), &failure) != nil ||
			failure["field"] != "storage" || failure["error"] == "" || len(result) != 0 {
			t.Fatalf("storage error not editable after retry (HTTP %d)", w.Code)
		}
		if redis.Mode == "managed" && !strings.Contains(failure["error"], "Redis") {
			t.Fatal("missing Redis guidance")
		}
		for _, private := range []string{cfg.Token, external.Password, external.User, "-----BEGIN", bad.CA} {
			if strings.Contains(w.Body.String(), private) {
				t.Fatal("private Redis settings leaked")
			}
		}
	}
}

func TestSetupRetryDoesNotReplaceConfirmedSettings(t *testing.T) {
	result := make(chan configuration, 1)
	handler := setupHandler(launch{Token: "setup-token", Retry: true, EmployeePort: 10443, ManagementLocal: true, RedisExternalOnly: true}, result)
	status := httptest.NewRecorder()
	handler.ServeHTTP(status, httptest.NewRequest("GET", "/v1/setup/status", nil))
	for _, part := range []string{`"phase":"failed"`, `"employee_port":10443`, `"management_local":true`, `"redis_external_only":true`} {
		if !strings.Contains(status.Body.String(), part) {
			t.Fatal(status.Body.String())
		}
	}
	for _, tc := range []struct {
		token string
		want  int
	}{{"", 403}, {"setup-token", 202}, {"setup-token", 409}} {
		r := httptest.NewRequest("POST", "/v1/setup/apply", strings.NewReader(`{"admin":"other","password":"do-not-store"}`))
		r.Header.Set("X-Setup-Token", tc.token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("retry returned %d", w.Code)
		}
	}
	if len(result) != 1 || <-result != (configuration{}) {
		t.Fatal("retry must reuse original settings")
	}
}

func TestDomainDefaults(t *testing.T) {
	d := domainDefaults{ManagementOrigin: "https://old.test", EmployeeOrigin: "https://staff.test"}
	var cfg configuration
	if err := cfg.validateDomains(d); err != nil || cfg != (configuration{}) {
		t.Fatal("omitted domains must not pin defaults")
	}
	cfg.ManagementOrigin = "https://new.test"
	if cfg.validateDomains(d) == nil {
		t.Fatal("cannot change a pre-provisioned certificate")
	}
	d.ManagementEditable = true
	cfg.GuestOrigin = "https://staff.test"
	if cfg.validateDomains(d) == nil {
		t.Fatal("existing employee address must remain reserved")
	}
	d.EmployeeUsesManagementHost = true
	d.EmployeeOrigin = "https://old.test:9443"
	cfg.ManagementOrigin = "https://[2001:db8::1]"
	cfg.GuestOrigin = "https://[2001:db8::1]:9443"
	if cfg.validateDomains(d) == nil {
		t.Fatal("derived employee host must follow IPv6 management address")
	}
}
