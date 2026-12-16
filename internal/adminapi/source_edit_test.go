package adminapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestEditLegacyIdentitySource(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	src := model.IdentitySource{
		Type: "ad", Name: "office", URL: "ldap://dc.example.test", BindDN: "CN=service",
		BindPassword: "directory-fixture", Servers: []model.IdentityServer{{Name: "backup", URL: "ldaps://backup.example.test"}},
	}
	ms.cfg.IdentitySources = []model.IdentitySource{src}
	const path = "/v1/identity-sources"

	code, body := call(t, ts, http.MethodGet, path, token, "")
	if code != 200 || !strings.Contains(body, src.URL) || !strings.Contains(body, `"bind_password_set":true`) || strings.Contains(body, src.BindPassword) {
		t.Fatalf("source list returned %d or failed to redact its credential", code)
	}
	code, body = call(t, ts, http.MethodPut, path+"/office", token, `{"type":"ad","url":"ldap://dc.example.test"}`)
	if code != 200 || ms.cfg.IdentitySources[0].AllowInsecureBind {
		t.Fatalf("legacy transport validation = %d %s", code, body)
	}
	code, body = call(t, ts, http.MethodPut, path+"/office", token, `{"type":"ad","url":"ldaps://dc.example.test","bind_dn":"CN=service","bind_password":""}`)
	if code != 200 || !strings.Contains(body, `"bind_password_set":true`) || strings.Contains(body, src.BindPassword) {
		t.Fatalf("secure update returned %d or failed to redact its credential", code)
	}
	updated := ms.cfg.IdentitySources[0]
	if updated.BindPassword != src.BindPassword || updated.URL != "ldaps://dc.example.test" || len(updated.Servers) != 1 || updated.Servers[0] != src.Servers[0] {
		t.Fatal("secure update lost the stored credential or alternate server")
	}
	for _, tc := range []struct{ path, body string }{
		{path + "/local", `{"type":"ldap","url":"ldaps://dc.example.test"}`},
		{path + "/office", `{"type":"local","url":"ldaps://dc.example.test"}`},
	} {
		code, body := call(t, ts, http.MethodPut, tc.path, token, tc.body)
		if code != 400 || !strings.Contains(body, "built-in local") {
			t.Errorf("protected source update = %d %s", code, body)
		}
	}
}

func TestSourceTransportCompatibility(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	operator := ms.admins["admin"]
	operator.Username, operator.Role = "observer", "auditor"
	ms.admins[operator.Username] = operator
	readonlyToken := login(t, ts, operator.Username, "password1")
	const path = "/v1/identity-sources"
	const authorized = `{"type":"ad","name":"office","url":"ldap://127.0.0.1:1","allow_insecure_bind":false}`
	code, _ := call(t, ts, http.MethodPost, path, readonlyToken, authorized)
	if code != 403 {
		t.Fatalf("read-only transport write = %d", code)
	}
	code, body := call(t, ts, http.MethodPost, path+"/test", token, authorized)
	if code != 200 || !strings.Contains(body, "connect") {
		t.Fatalf("unsaved ordinary LDAP test = %d %s", code, body)
	}
	code, body = call(t, ts, http.MethodPost, path, token, authorized)
	if code != 201 || !strings.Contains(body, `"allow_insecure_bind":true`) {
		t.Fatalf("explicit ordinary LDAP save = %d %s", code, body)
	}
	if code, body = call(t, ts, http.MethodGet, path, token, ""); code != 200 || !strings.Contains(body, `"allow_insecure_bind":true`) {
		t.Fatalf("saved source list = %d %s", code, body)
	}
	for _, req := range []string{
		`{"type":"local","url":"ldap://dc.example.test","allow_insecure_bind":true}`,
		`{"type":"other","url":"ldap://dc.example.test","allow_insecure_bind":true}`,
	} {
		if code, _ = call(t, ts, http.MethodPut, path+"/office", token, req); code != 400 {
			t.Errorf("incorrect source type write = %d", code)
		}
	}
	for _, req := range []string{
		`{"type":"ad","url":"ldaps://dc.example.test","allow_insecure_bind":true}`,
		`{"type":"ad","url":"ldap://dc.example.test","start_tls":true,"allow_insecure_bind":true}`,
		`{"type":"ad","url":"ldap://dc.example.test","allow_insecure_bind":true,"servers":[{"name":"backup","url":"ldaps://backup.example.test"}]}`,
	} {
		if code, body = call(t, ts, http.MethodPut, path+"/office", token, req); code != 200 || strings.Contains(body, `"allow_insecure_bind":true`) {
			t.Errorf("legacy client overrode endpoint transport: %d %s", code, body)
		}
	}
	const restored = `{"type":"ad","url":"ldaps://dc.example.test"}`
	before := ms.version
	if code, _ = call(t, ts, http.MethodPut, path+"/office", token, restored); code != 200 || ms.cfg.IdentitySources[0].AllowInsecureBind {
		t.Fatalf("return to verified LDAP transport = %d", code)
	}
	stale := fmt.Sprintf(`{"type":"ad","url":"ldap://dc.example.test","allow_insecure_bind":true,"expected_version":%d}`, before)
	if code, _ = call(t, ts, http.MethodPut, path+"/office", token, stale); code != 409 || ms.cfg.IdentitySources[0].AllowInsecureBind {
		t.Fatalf("stale update re-enabled ordinary LDAP: %d", code)
	}
	current := fmt.Sprintf(`{"type":"ad","url":"ldaps://new.example.test","expected_version":%d}`, ms.version)
	if code, _ = call(t, ts, http.MethodPut, path+"/office", token, current); code != 200 {
		t.Fatalf("current edit failed: %d", code)
	}
}
