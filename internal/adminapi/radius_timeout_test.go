package adminapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestRADIUSSessionTimeoutWrites(t *testing.T) {
	server, _, _ := testServer(t)
	token := login(t, server, "admin", "password1")
	for _, test := range []struct {
		seconds string
		valid   bool
	}{
		{"", true}, {"0", true}, {"300", true}, {"4294967295", true},
		{"-1", false}, {"1.5", false}, {"5m", false}, {"1e3", false}, {" 30 ", false}, {"4294967296", false},
	} {
		for _, method := range []string{http.MethodPost, http.MethodPut} {
			path := "/v1/radius-profiles"
			if method == http.MethodPut {
				path += "/test-time"
			}
			body := fmt.Sprintf(`{"name":"test-time","session_timeout":%q}`, test.seconds)
			code, reply := call(t, server, method, path, token, body)
			if test.valid && code != http.StatusCreated || !test.valid && (code != http.StatusBadRequest || !strings.Contains(reply, "Session-Timeout")) {
				t.Errorf("%s %s seconds=%q: got HTTP %d %s", method, path, test.seconds, code, reply)
			}
		}
	}
	for values, expected := range map[string]int{
		`["30"]`: 201, `["0"]`: 201, `[""]`: 400, `["1.5"]`: 400, `["300","3600"]`: 400, `["4294967296"]`: 400,
	} {
		body := fmt.Sprintf(`{"name":"per-device","session_timeout":"60","vendor_attributes":{"fortinet":{"sEsSiOn-timeOUT":%s}}}`, values)
		if code, reply := call(t, server, http.MethodPost, "/v1/radius-profiles", token, body); code != expected {
			t.Errorf("profile vendor Session-Timeout %s: HTTP %d %s", values, code, reply)
		}
	}
}

func TestRADIUSPolicyTimeoutRequiresProfile(t *testing.T) {
	server, db, _ := testServer(t)
	db.cfg.RadiusProfiles = []model.RadiusProfile{{Name: "access", SessionTimeout: "900"}}
	token := login(t, server, "admin", "password1")
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		path := "/v1/policies"
		if method == http.MethodPut {
			path += "/new"
		}
		for _, outputs := range []string{
			`{"radius":{"session_timeout":"0"}}`,
			`{"radius":{"session_timeout":"300"}}`,
			`{"radius":{"session_timeout":"-1"}}`,
			`{"radius":{"vendor_attributes":{"*":{"Session-Timeout":["300"]}}}}`,
			`{"radius":{"vendor_attributes":{"huawei":{"sEsSiOn-TimeOUT":["300","600"]}}}}`,
			`{"radius_profile":"access","radius":{"session_timeout":"300"}}`,
			`{"radius_profile":"access","radius":{"vendor_attributes":{"fortinet":{"session-timeout":["300"]}}}}`,
			`{"radius_profile":"missing"}`,
		} {
			for _, enabled := range []bool{true, false} {
				body := fmt.Sprintf(`{"name":"new","enabled":%t,"allow":true,"match":{"protocol":"radius"},"outputs":%s}`, enabled, outputs)
				code, reply := call(t, server, method, path, token, body)
				if code != 400 || (!strings.Contains(reply, "Session-Timeout") && !strings.Contains(reply, "RADIUS profile")) {
					t.Errorf("%s %s: got HTTP %d %s", method, body, code, reply)
				}
			}
		}
	}
	if len(db.cfg.Policies) != 0 || db.version != 1 {
		t.Fatal("rejected policies must not change configuration")
	}
}

func TestRADIUSLegacyTimeoutTransition(t *testing.T) {
	server, db, _ := testServer(t)
	db.cfg.RadiusProfiles = []model.RadiusProfile{{Name: "guest", SessionTimeout: "900", VLAN: "101", FilterID: "Guest-ACL"}}
	db.cfg.Policies = []model.Policy{
		{Name: "legacy", Outputs: model.Outputs{Radius: &model.RadiusAttrs{SessionTimeout: "300", VLAN: "100", VendorAttributes: model.RadiusVendorAttributes{"fortinet": {"Session-Timeout": {"120"}}}}}},
		{Name: "hidden", Outputs: model.Outputs{RadiusProfileRef: "guest", Radius: &model.RadiusAttrs{SessionTimeout: "30"}}},
	}
	token := login(t, server, "admin", "password1")
	put := func(name, outputs string, want int) {
		t.Helper()
		body := fmt.Sprintf(`{"name":%q,"enabled":true,"allow":true,"match":{"protocol":"radius","user_groups":[%q]},"outputs":%s}`, name, name, outputs)
		if code, reply := call(t, server, http.MethodPut, "/v1/policies/"+name, token, body); code != want {
			t.Fatalf("write %s: got HTTP %d, want %d: %s", name, code, want, reply)
		}
	}
	const original = `{"radius":{"session_timeout":"300","vlan":"100","vendor_attributes":{"fortinet":{"Session-Timeout":["120"]}}}}`
	put("legacy", original, 201)
	put("copy", original, 400)
	put("legacy", strings.Replace(original, "300", "600", 1), 400)
	put("legacy", strings.Replace(original, "120", "240", 1), 400)
	put("legacy", strings.Replace(original, "fortinet", "*", 1), 400)
	put("legacy", strings.Replace(original, `"radius":`, `"radius_profile":"guest","radius":`, 1), 400)
	put("hidden", `{"radius_profile":"guest","radius":{"session_timeout":"30"}}`, 201)
	put("hidden", `{"radius":{"session_timeout":"30"}}`, 400)
	put("hidden", `{"radius":{"vlan":"106","filter_id":"kept"}}`, 201)
	if hidden := db.cfg.Policies[1].Outputs.Radius; hidden == nil || hidden.SessionTimeout != "" || hidden.FilterID != "kept" || hidden.VLAN != "106" {
		t.Fatalf("non-timeout attributes lost on detach: %+v", hidden)
	}
	put("legacy", `{"access_type":"portal","radius_profile":"guest"}`, 201)
	if o := db.cfg.Policies[0].Outputs; o.Radius != nil || o.RadiusProfileRef != "guest" || o.AccessType != "portal" {
		t.Fatalf("unexpected stored attributes: %+v", o)
	}
	put("legacy", original, 400)
	code, reply := call(t, server, http.MethodPost, "/v1/policies/test", token, `{"protocol":"radius","user_groups":["legacy"]}`)
	var result struct {
		Allowed bool          `json:"allowed"`
		Outputs model.Outputs `json:"outputs"`
	}
	if code != 200 || json.Unmarshal([]byte(reply), &result) != nil || !result.Allowed {
		t.Fatalf("simulation failed: %d %s", code, reply)
	}
	if r := result.Outputs.Radius; r == nil || r.SessionTimeout != "900" || r.FilterID != "Guest-ACL" || r.VLAN != "101" {
		t.Fatalf("simulation did not use named profile: %d %s", code, reply)
	}
}

func TestRADIUSProfileAssignmentRoles(t *testing.T) {
	for _, role := range []string{"admin", "super_admin", "policy_admin", "operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			server, db, _ := testServer(t)
			admin := db.admins["admin"]
			admin.Role = role
			db.admins["admin"] = admin
			token := login(t, server, "admin", "password1")
			check := func(method, path, body string, expected int) {
				t.Helper()
				if status, _ := call(t, server, method, path, token, body); status != expected {
					t.Errorf("%s %s got HTTP %d, want %d", method, path, status, expected)
				}
			}
			wantSave, wantDelete := 201, 204
			if role == "operator" || role == "auditor" {
				wantSave, wantDelete = 403, 403
			}
			check("GET", "/v1/radius-profiles", "", 200)
			check("POST", "/v1/radius-profiles", `{"name":"visitors","session_timeout":"300"}`, wantSave)
			const rule = `{"name":"test","enabled":true,"allow":true,"match":{"protocol":"radius"},"outputs":{"radius_profile":"visitors"}}`
			check("POST", "/v1/policies", rule, wantSave)
			check("POST", "/v1/policies/test", `{"protocol":"radius"}`, 200)
			check("PUT", "/v1/policies/test", rule, wantSave)
			check("DELETE", "/v1/policies/test", "", wantDelete)
			check("DELETE", "/v1/radius-profiles/visitors", "", wantDelete)
		})
	}
}
