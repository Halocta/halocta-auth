package sidecar

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

const portalTestGatewayKey = "gateway-test-key-separate-from-approval-key"
const portalTestApprovalKey = "approval-test-key-separate-from-gateway-key"

func TestGenericPortalAllowsSelectedGatewayDevices(t *testing.T) {
	l := gatewayLab(t)
	l.cfg.Portal.GatewayDevices = []string{"Visitor gateway"}
	direct := *l.cfg.Portal
	direct.GatewayGroup = ""
	if err := direct.Validate(); err != nil {
		t.Fatalf("selecting a device must not require a group: %v", err)
	}
	l.cfg.Devices = append(l.cfg.Devices,
		model.Device{Name: "Visitor gateway address", ParentDevice: "Visitor gateway", IP: "192.0.2.253"},
		model.Device{Name: "Spare gateway", IP: "192.0.2.252", Groups: []string{"gateways"}},
	)
	l.p.cfg.Gateways[0].NAS = "192.0.2.253"
	const spareKey = "test-unselected-spare-gateway-service-key"
	l.p.cfg.Gateways = append(l.p.cfg.Gateways, PortalGatewayConfig{
		ID: "spare", NAS: "192.0.2.252", Subnet: "198.51.100.0/24", Key: spareKey,
	})
	if err := l.p.configureGateways(); err != nil {
		t.Fatal(err)
	}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	client := gatewayTestClient{t, l}
	client.start("198.51.100.10")
	client.request("GET", "/portal/api/gateways/spare/grants", spareKey, "", 403)
	l.cfg.Portal.GatewayDevices = nil
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	client.request("GET", "/portal/api/gateways/spare/grants", spareKey, "", 200)
}

func TestGenericPortalRuntimeUsesTheAuthenticatedGatewayEntry(t *testing.T) {
	l := gatewayLab(t)
	request := func(key, entry string) int {
		r := httptest.NewRequest("GET", "/portal/api/gateways/branch/grants", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("X-Halocta-Gateway-Entry", entry)
		w := httptest.NewRecorder()
		l.p.handler().ServeHTTP(w, r)
		return w.Code
	}
	const entry = "http://198.51.100.1:8812/"
	if request(portalTestApprovalKey, entry) != 401 || request(portalTestGatewayKey, "http://192.0.2.1:8812/") != 200 || len(l.p.Runtime().Gateways) != 0 {
		t.Fatal("an out-of-subnet or unauthenticated address was reported")
	}
	if request(portalTestGatewayKey, entry) != 200 {
		t.Fatal("gateway poll failed")
	}
	got := l.p.Runtime()
	if !got.Valid() || !got.GatewayEnabled || got.Origin != l.p.cfg.Origin ||
		len(got.Gateways) != 1 || got.Gateways[0] != (model.PortalGatewayLink{ID: "branch", URL: entry}) {
		t.Fatalf("incorrect site addresses: %+v", got)
	}
	l.p.gatewayLinks["branch"] = portalGatewayLink{address: entry, seen: time.Now().Add(-time.Minute)}
	if len(l.p.Runtime().Gateways) != 0 {
		t.Fatal("an expired gateway address was reported")
	}
}

func gatewayLab(t *testing.T) *portalLab {
	t.Helper()
	l := newPortalLab(t)
	l.cfg.Portal.GatewayEnabled = true
	l.cfg.Portal.GatewayGroup = "gateways"
	l.cfg.Portal.ExternalApproval = true
	l.cfg.Devices = append(l.cfg.Devices, model.Device{
		Name: "Visitor gateway", IP: "192.0.2.254", Groups: []string{"gateways"},
	})
	l.cfg.Policies = append([]model.Policy{
		{Name: "guest internet", Enabled: true, Allow: true, Priority: 1,
			Match:   model.Match{DeviceGroups: []string{"gateways"}, UserGroups: []string{"guests"}, Protocol: "radius"},
			Outputs: model.Outputs{Radius: &model.RadiusAttrs{SessionTimeout: "90"}}},
	}, l.cfg.Policies...)
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	l.p.cfg.Gateways = []PortalGatewayConfig{{ID: "branch", NAS: "192.0.2.254", Subnet: "198.51.100.0/24", Key: portalTestGatewayKey}}
	l.p.cfg.ApprovalKey = portalTestApprovalKey
	if err := l.p.configureGateways(); err != nil {
		t.Fatal(err)
	}
	return l
}

type gatewayTestClient struct {
	t *testing.T
	l *portalLab
}

func (g gatewayTestClient) request(method, path, key, body string, status int) string {
	g.t.Helper()
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	} else if method == http.MethodPost {
		r.Header.Set("Origin", g.l.p.cfg.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	w := httptest.NewRecorder()
	g.l.p.handler().ServeHTTP(w, r)
	if w.Code != status {
		g.t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, status, w.Body.String())
	}
	return w.Body.String()
}

func (g gatewayTestClient) start(ip string) string {
	g.t.Helper()
	path := "/portal/api/gateways/branch/sessions"
	body := `{"ip":"` + ip + `","mac":"02:01:02:03:04:05"}`
	got := g.request(http.MethodPost, path, portalTestGatewayKey, body, http.StatusOK)
	var reply struct {
		LoginURL string `json:"login_url"`
	}
	if err := json.Unmarshal([]byte(got), &reply); err != nil {
		g.t.Fatal(err)
	}
	location, err := url.Parse(reply.LoginURL)
	if err != nil || location.Scheme+"://"+location.Host != g.l.p.cfg.Origin || !strings.HasPrefix(location.Path, "/portal/") {
		g.t.Fatalf("unexpected login URL %q", reply.LoginURL)
	}
	return location.Path
}

func (g gatewayTestClient) approvals() []string {
	g.t.Helper()
	var body struct{ Requests []struct{ ID string } }
	res := g.request(http.MethodGet, "/portal/api/approvals", portalTestApprovalKey, "", http.StatusOK)
	if err := json.Unmarshal([]byte(res), &body); err != nil {
		g.t.Fatal(err)
	}
	var ids []string
	for _, pending := range body.Requests {
		ids = append(ids, pending.ID)
	}
	return ids
}

func TestGenericPortalPasswordWaitsForGateway(t *testing.T) {
	l := gatewayLab(t)
	client := gatewayTestClient{t, l}
	const gateway = "/portal/api/gateways/branch"
	const body = `{"ip":"203.0.113.10","mac":"02:01:02:03:04:05"}`
	client.request("POST", gateway+"/sessions", portalTestApprovalKey, body, 401)
	client.request("POST", gateway+"/sessions", portalTestGatewayKey, body, 400)
	path := client.start("198.51.100.10")
	if page := client.request("GET", path, "", "", 200); !strings.Contains(page, "登录联网") || strings.Contains(page, `value="teams"`) {
		t.Fatal("guest page should show password sign-in and keep enterprise providers in approval")
	}
	client.request("POST", path, "", "method=teams", 403)
	client.request("POST", path, "", "method=password&username=bob&password=correct", 303)
	if page := client.request("GET", path, "", "", 200); !strings.Contains(page, "等待网关放行") {
		t.Fatal("guest must see gateway application as pending")
	}
	grants := client.request("GET", gateway+"/grants", portalTestGatewayKey, "", 200)
	if !strings.Contains(grants, `"ip":"198.51.100.10"`) || !strings.Contains(grants, `"applied":false`) {
		t.Fatalf("gateway did not receive pending grant: %s", grants)
	}
	grant := gateway + "/grants/" + strings.TrimPrefix(path, "/portal/")
	client.request("PUT", grant, portalTestApprovalKey, "", 401)
	client.request("PUT", grant, portalTestGatewayKey, "", 204)
	client.request("PUT", grant, portalTestGatewayKey, "", 204)
	if page := client.request("GET", path, "", "", 200); !strings.Contains(page, "已连接访客网络") || l.commands != 0 {
		t.Fatal("the confirmed gateway grant must complete without Cisco CoA")
	}
	l.cfg.PortalPage = &model.PortalPage{Title: "Updated title"}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(client.request("GET", gateway+"/grants", portalTestGatewayKey, "", 200), `"applied":true`) {
		t.Fatal("cosmetic change interrupted a granted session")
	}
	l.cfg.Policies[0].Allow = false
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	if grants := client.request("GET", gateway+"/grants", portalTestGatewayKey, "", 200); !strings.Contains(grants, `"grants":[]`) {
		t.Fatalf("configuration change must withdraw the old grants: %s", grants)
	}
}

func TestGenericPortalExternalApprovalIsBoundAndSingleUse(t *testing.T) {
	l := gatewayLab(t)
	client := gatewayTestClient{t, l}
	first := client.start("198.51.100.11")
	second := client.start("198.51.100.12")
	client.request("GET", "/portal/api/approvals", portalTestGatewayKey, "", 401)
	if ids := client.approvals(); len(ids) != 0 {
		t.Fatal("approval system sees requests only after visitor submission")
	}
	client.request("POST", first, "", "method=request-approval", 303)
	client.request("POST", first, "", "method=request-approval", 303)
	if page := client.request("GET", first+"/approval", "", "", 200); !strings.Contains(page, "正在等待企业审批") {
		t.Fatal("visitor does not see submitted approval")
	}
	ids := client.approvals()
	if len(ids) != 1 {
		t.Fatalf("expected one idempotent request, got %d", len(ids))
	}
	path := "/portal/api/approvals/" + ids[0]
	accept := `{"decision":"approve","approver":"manager"}`
	reject := `{"decision":"deny","approver":"manager"}`
	client.request("PUT", path, portalTestGatewayKey, accept, 401)
	client.request("PUT", path, portalTestApprovalKey, accept, 204)
	client.request("PUT", path, portalTestApprovalKey, accept, 204)
	client.request("PUT", path, portalTestApprovalKey, reject, 409)
	grants := client.request("GET", "/portal/api/gateways/branch/grants", portalTestGatewayKey, "", 200)
	if !strings.Contains(grants, "198.51.100.11") || strings.Contains(grants, "198.51.100.12") {
		t.Fatalf("approval was not limited to the requesting session: %s", grants)
	}
	client.request("POST", second, "", "method=request-approval", 303)
	ids = client.approvals()
	if len(ids) != 1 {
		t.Fatalf("expected second pending request, got %d", len(ids))
	}
	client.request("PUT", "/portal/api/approvals/"+ids[0], portalTestApprovalKey, reject, 204)
	if page := client.request("GET", second+"/approval", "", "", 200); !strings.Contains(page, "接入申请未通过") {
		t.Fatal("declined request must be visible to its visitor")
	}
}

func TestGenericPortalEmployeeMethodsRequireAnApprovedIdentity(t *testing.T) {
	l := gatewayLab(t)
	teams := "entra:" + l.p.cfg.TeamsTenant + ":00000000-0000-4000-8000-000000000002"
	wecom := "wecom:corp:employee"
	l.p.cfg.Approvers = []string{teams, wecom}
	client := gatewayTestClient{t, l}
	for i, method := range []string{"teams", "wecom"} {
		path := client.start([]string{"198.51.100.21", "198.51.100.22"}[i])
		guest := client.request("GET", path, "", "", 200)
		formValue := `value="` + method + `"`
		if strings.Contains(guest, formValue) || !strings.Contains(guest, `href="`+path+`/approval"`) {
			t.Fatalf("%s is only available on the approval page", method)
		}
		session, ok := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
		if !ok {
			t.Fatal("guest session disappeared")
		}
		scan := client.request("GET", "/portal/"+session.scan, "", "", 200)
		if !strings.Contains(scan, formValue) {
			t.Fatalf("%s unavailable in the employee view", method)
		}
		if err := l.p.approve(context.Background(), session, "enterprise:other-user", method); err == nil {
			t.Fatalf("%s granted access to an employee outside the allowlist", method)
		}
		if err := l.p.approve(context.Background(), session, l.p.cfg.Approvers[i], method); err != nil {
			t.Fatalf("%s rejected the authorized employee: %v", method, err)
		}
		updated, _ := l.p.lookup(session.token)
		if updated.state != "reauth" || updated.subject != "guest:"+session.key.mac || updated.actor != l.p.cfg.Approvers[i] {
			t.Fatal("approver identity or authorization state was not bound to the guest")
		}
	}
}
