package adminapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestPolicyTestMAB(t *testing.T) {
	ts, db, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	const mac = "02:ab:cd:ef:12:34"
	db.mu.Lock()
	db.cfg.Endpoints = []model.Endpoint{
		{MAC: mac, Enabled: true, Groups: []string{"printers"}},
		{MAC: "02:ab:cd:ef:12:35", Enabled: false, Groups: []string{"printers"}},
		{MAC: "02:ab:cd:ef:12:36", Enabled: true},
	}
	db.cfg.EndpointGroups = []model.EndpointGroup{{Name: "printers"}, {Name: "cameras"}}
	// An account with the same name would match a different group and time.
	db.cfg.Users = []model.User{{Username: mac, TZ: "Asia/Shanghai", Groups: []string{"staff"}}}
	db.cfg.UserGroups = []model.UserGroup{{Name: "printers", TZ: "UTC"}}
	db.cfg.Policies = []model.Policy{
		{Name: "staff", Priority: 1, Enabled: true, Match: model.Match{UserGroups: []string{"staff"}}},
		{Name: "print", Priority: 2, Enabled: true, Allow: true, Match: model.Match{
			Protocol: "radius", EndpointGroups: []string{"printers"}, UserGroups: []string{"printers"},
			Rules: []model.Condition{
				{Field: "radius_method", Values: []string{"mab"}},
				{Field: "access_type", Values: []string{"mab"}},
			},
			Time: &model.TimeWindow{Start: "09:00", End: "11:00", TZ: model.TimeZoneUser},
		}},
		{Name: "video", Priority: 3, Enabled: true, Match: model.Match{EndpointGroups: []string{"cameras"}}},
		{Name: "fallback", Priority: 4, Enabled: true, Allow: true},
	}
	db.mu.Unlock()
	const path = "/v1/policies/test"
	for _, tc := range []struct {
		name, username, extra, status, policy string
		allow                                 bool
	}{
		{"registered", mac, "", "registered", "print", true},
		{"switch notation", "02AB.CDEF.1234", "", "registered", "print", true},
		{"legacy endpoint groups", mac, `,"user_groups":["staff"]`, "registered", "print", true},
		{"explicit zone", mac, `,"user_tz":"Asia/Shanghai"`, "registered", "fallback", true},
		{"explicit access type", mac, `,"access_type":"portal"`, "registered", "fallback", true},
		{"ungrouped", "02abcdef1236", "", "registered", "fallback", true},
		{"disabled", "02-AB-CD-EF-12-35", "", "unavailable", "", false},
		{"absent", "02:ab:cd:ef:12:37", `,"endpoint_groups":[]`, "unavailable", "", false},
		{"invalid address", "visitor", "", "unavailable", "", false},
		{"simulated", "visitor", `,"endpoint_groups":["printers"]`, "simulated", "print", true},
		{"simulated zone", mac, `,"endpoint_groups":["printers"]`, "simulated", "print", true},
		{"override", mac, `,"endpoint_groups":["cameras"]`, "simulated", "video", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := `{"protocol":"radius","radius_method":"mab","time":"2026-12-16T10:00:00Z","username":"` + tc.username + `"` + tc.extra + `}`
			code, body := call(t, ts, http.MethodPost, path, token, req)
			var got struct {
				Allowed bool
				Policy  string
				Status  string `json:"endpoint_status"`
				Chain   []json.RawMessage
			}
			if code != 200 || json.Unmarshal([]byte(body), &got) != nil || got.Status != tc.status || got.Policy != tc.policy ||
				got.Allowed != tc.allow || got.Chain == nil || (len(got.Chain) == 0) != (tc.status == "unavailable") {
				t.Fatalf("%d %s", code, body)
			}
		})
	}
	for _, extra := range []string{`"radius_source":"local"`, `"radius_source":"ad","endpoint_groups":["printers"]`, `"endpoint_groups":["unknown"]`} {
		req := `{"protocol":"radius","radius_method":"mab","username":"` + mac + `",` + extra + `}`
		if code, body := call(t, ts, http.MethodPost, path, token, req); code != 400 {
			t.Fatalf("invalid MAB input %s: %d %s", extra, code, body)
		}
	}
	req := `{"protocol":"radius","radius_method":"pap","radius_source":"local","username":"` + mac + `"}`
	if code, body := call(t, ts, http.MethodPost, path, token, req); code != 200 || !strings.Contains(body, `"policy":"staff"`) || strings.Contains(body, "endpoint_status") {
		t.Fatalf("PAP simulation changed: %d %s", code, body)
	}
}

func TestEndpointPolicyGroupAPI(t *testing.T) {
	ts, _, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	check := func(method, path, body string, want int) string {
		t.Helper()
		code, out := call(t, ts, method, path, token, body)
		if code != want {
			t.Fatalf("%s %s %s: %d; want %d: %s", method, path, body, code, want, out)
		}
		return out
	}
	const policies = "/v1/policies"
	const groups = "/v1/groups/endpoint"
	const match = `{"protocol":"radius","endpoint_groups":["approved"],"user_groups":["approved"]}`
	const policy = `{"name":"visitors","enabled":true,"allow":true,"match":` + match + `}`
	check(http.MethodPost, "/v1/groups/user", `{"name":"approved"}`, 200)
	check(http.MethodPost, policies, policy, 400)
	check(http.MethodPost, groups, `{"name":" approved "}`, 400)
	check(http.MethodPost, groups, `{"name":"approved"}`, 200)
	check(http.MethodPost, policies, policy, 201)
	for _, m := range []string{
		`{"protocol":"tacacs","endpoint_groups":["approved"]}`,
		`{"rules":[{"field":"endpoint_groups","values":[]}]}`,
		`{"rules":[{"field":"endpoint_groups","values":["absent"]}]}`,
		`{"rules":[{"field":"endpoint_groups","values":["approved"]},{"field":"protocol","values":["tacacs"]}],"logic":"1 or 2"}`,
		`{"endpoint_groups":["approved"],"logic":"1 and 2"}`,
	} {
		check(http.MethodPost, policies, `{"name":"invalid","enabled":false,"match":`+m+`}`, 400)
	}
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"protocol":"radius","user_groups":["approved"],"device_groups":["approved"]}`, false},
		{`{"protocol":"radius","endpoint_groups":["approved"]}`, false},
		{`{"protocol":"radius","user_groups":["approved"],"endpoint_groups":["approved"]}`, true},
		{`{"protocol":"radius","user_groups":["approved"]}`, false},
	} {
		out := check(http.MethodPost, policies+"/test", tc.body, 200)
		var result struct {
			Allowed bool `json:"allowed"`
		}
		if err := json.Unmarshal([]byte(out), &result); err != nil || result.Allowed != tc.want {
			t.Fatalf("%v: %s", tc, out)
		}
	}
	check(http.MethodPost, policies+"/test", `{"protocol":"tacacs","endpoint_groups":["approved"]}`, 400)
	check(http.MethodPost, policies+"/test", `{"protocol":"radius","endpoint_groups":["unknown"]}`, 400)
	if out := check(http.MethodDelete, groups+"/approved", "", 400); !strings.Contains(out, "visitors") {
		t.Fatal(out)
	}
	check(http.MethodPut, policies+"/visitors", `{"name":"visitors","enabled":false,"match":{"rules":[{"field":"endpoint_groups","values":["approved"]}]}}`, 201)
	check(http.MethodDelete, groups+"/approved", "", 400)
	check(http.MethodDelete, policies+"/visitors", "", 204)
	check(http.MethodDelete, groups+"/approved", "", 200)
}
