package adminapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"halocta/internal/model"
	"halocta/internal/portalingress"
	"halocta/internal/store"
)

func TestPortalBundleDedicatedOrigins(t *testing.T) {
	ts, api, data := testDelivery(t)
	domains := []string{"https://staff.example.test", "https://guests.example.test:8843"}
	data.cfg.Portal.PortalOrigin = domains[0]
	data.cfg.Portal.Portals = []model.PortalSettings{
		{PortalName: "Lobby", PortalPath: "lobby"},
		{PortalName: "Guests", PortalPath: "guests", PortalOrigin: domains[1], Disabled: true},
	}
	for i := range data.cfg.Devices {
		if data.cfg.Devices[i].Name == "a" {
			data.cfg.Devices[i].Vendor = "unifi"
		}
	}
	plan := portalPlan{Origin: "https://gateway.example.test", Sites: []portalSitePlan{{
		Site: "east", Node: "east", Upstream: "https://node.example.test:8843",
		Gateways: []portalGatewayPlan{{ID: "e1", Device: "a", NAS: "192.0.2.1", Subnet: "10.10.1.0/24"}},
	}}}
	files, err := portalFiles(plan, data.cfg, []store.Node{data.nodes["east"].Node})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"portal-ingress.json", "portal-ingress-nginx.json"} {
		var config portalingress.Config
		if err := json.Unmarshal(files[name], &config); err != nil || !slices.Equal(config.PortalOrigins, domains) || config.Origin != plan.Origin {
			t.Errorf("%s has wrong origin list %q (%v)", name, config.PortalOrigins, err)
		}
	}
	args := "--portal-origin '" + strings.Join(domains, "' --portal-origin '") + "'"
	guide := string(files["README.txt"])
	if !strings.Contains(guide, "\n"+args+"\n") || !strings.Contains(guide, "--portal "+plan.Origin+" "+args+" --key-file") {
		t.Error("missing dedicated portal origins in gateway or UniFi arguments")
	}
	api.NativeRelease.Management = domains[1]
	admin := login(t, ts, "admin", "password1")
	body, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	status, raw := call(t, ts, "POST", "/v1/portal/deployment", admin, string(body))
	if status != 400 || !strings.Contains(raw, "管理台") {
		t.Fatalf("reserved domain check returned %d", status)
	}
}
