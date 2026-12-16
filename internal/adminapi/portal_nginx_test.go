package adminapi

import (
	"encoding/json"
	"strings"
	"testing"

	"halocta/internal/model"
	"halocta/internal/store"
)

func TestPortalNginxVirtualHosts(t *testing.T) {
	p := &model.PortalSettings{
		PortalOrigin: "https://guest.example.test",
		PortalName:   "free-text-must-not-be-used",
		Portals: []model.PortalSettings{
			{PortalOrigin: "https://staff.example.test:18843"},
			{PortalOrigin: "https://staff.example.test:18844", Disabled: true},
			{Description: "not-for-the-config"},
		},
	}
	files := map[string][]byte{}
	const shared = "https://192.0.2.24:8443"
	if err := addPortalNginx(files, p, shared); err != nil {
		t.Fatal(err)
	}
	conf := string(files["nginx/portal.conf"])
	for want, n := range map[string]int{
		"server_name 192.0.2.24;":                  1,
		"server_name guest.example.test;":          1,
		"server_name staff.example.test;":          2,
		"listen 443 ssl;":                          1,
		"listen 8443 ssl;":                         1,
		"listen 18843 ssl;":                        1,
		"listen 18844 ssl;":                        1,
		"proxy_pass http://127.0.0.1:18845;":       4,
		"proxy_set_header Host $http_host;":        4,
		"location ^~ /portal/ {":                   4,
		"location ^~ /portal/api/ { return 404; }": 3,
		"location / { return 404; }":               4,
		"access_log off;":                          4,
		"free-text-must-not-be-used":               0,
		"not-for-the-config":                       0,
	} {
		if got := strings.Count(conf, want); got != n {
			t.Errorf("count(%q) = %d, want %d", want, got, n)
		}
	}
	if !strings.Contains(string(files["nginx/README.txt"]), "127.0.0.1:18845") {
		t.Fatal("guide did not match the loopback listener")
	}
}

func TestPortalNginxRejectsUnsafeOrigins(t *testing.T) {
	const shared = "https://gateway.example.test"
	for _, raw := range []string{
		"https://*.example.test", "https://$host.example.test", "https://guest;include", "https://guest\n}",
		"https://guest.example.test/", "https://guest.example.test:65536", "https://guest.example.test:0",
		"http://guest.example.test", "https://admin@guest.example.test", "https://guest.example.test?url=x",
	} {
		files := map[string][]byte{}
		if addPortalNginx(files, nil, raw) == nil || len(files) > 0 {
			t.Errorf("unsafe shared origin accepted: %q", raw)
		}
		if addPortalNginx(files, &model.PortalSettings{PortalOrigin: raw}, shared) == nil || len(files) > 0 {
			t.Errorf("unsafe dedicated origin accepted: %q", raw)
		}
	}
	if addPortalNginx(map[string][]byte{}, &model.PortalSettings{PortalOrigin: shared}, shared+":443") == nil {
		t.Fatal("duplicate HTTPS listener accepted")
	}
}

func TestPortalNginxDeploymentPair(t *testing.T) {
	_, _, data := testDelivery(t)
	data.cfg.Portal.PortalOrigin = "https://guests.example.test"
	plan := portalPlan{
		Origin: "https://gateway.example.test",
		Sites: []portalSitePlan{{
			Site: "east", Node: "east", Upstream: "https://node.example.test:8843",
			Gateways: []portalGatewayPlan{{ID: "e1", Device: "a", NAS: "192.0.2.1", Subnet: "10.10.1.0/24"}},
		}},
	}
	files, err := portalFiles(plan, data.cfg, []store.Node{data.nodes["east"].Node})
	if err != nil {
		t.Fatal(err)
	}
	var direct, proxy struct {
		Listen        string   `json:"listen"`
		Cert          string   `json:"cert_file"`
		Key           string   `json:"key_file"`
		PortalOrigins []string `json:"portal_origins"`
	}
	if json.Unmarshal(files["portal-ingress.json"], &direct) != nil ||
		json.Unmarshal(files["portal-ingress-nginx.json"], &proxy) != nil {
		t.Fatal("invalid ingress configuration")
	}
	if direct.Listen != ":443" || direct.Cert == "" || direct.Key == "" ||
		proxy.Listen != "127.0.0.1:18843" || proxy.Cert != "" || proxy.Key != "" ||
		len(proxy.PortalOrigins) != 1 || proxy.PortalOrigins[0] != data.cfg.Portal.PortalOrigin ||
		strings.Count(string(files["nginx/portal.conf"]), "proxy_pass http://"+proxy.Listen+";") != 2 {
		t.Fatal("inconsistent direct TLS and Nginx bundle options")
	}
	// A device login can use a site portal's virtual host. Device-only
	// origins must not become eligible gateway redirect destinations.
	plan.Devices = []portalDevicePlan{
		{ID: "a", Device: "a", Vendor: "fortinet", Mode: "external", NAS: "192.0.2.1", LoginOrigin: data.cfg.Portal.PortalOrigin, LoginSlug: "welcome", ControllerOrigin: "https://a.example:1003"},
		{ID: "b", Device: "b", Vendor: "fortinet", Mode: "external", NAS: "192.0.2.2", LoginOrigin: "https://hotel.example", LoginSlug: "welcome", ControllerOrigin: "https://b.example:1003"},
	}
	files, err = portalFiles(plan, data.cfg, []store.Node{data.nodes["east"].Node})
	if err != nil {
		t.Fatal(err)
	}
	conf := string(files["nginx/portal.conf"])
	if strings.Count(conf, "server_name guests.example.test;") != 1 || strings.Count(conf, "server_name hotel.example;") != 1 ||
		strings.Count(conf, "location ^~ /portal/api/ { return 404; }") != 2 ||
		json.Unmarshal(files["portal-ingress-nginx.json"], &proxy) != nil || len(proxy.PortalOrigins) != 1 ||
		proxy.PortalOrigins[0] != data.cfg.Portal.PortalOrigin || strings.Contains(string(files["README.txt"]), "--portal-origin 'https://hotel.example'") {
		t.Fatal("mixed deployment did not isolate device-specific hosts from gateway origins")
	}
	plan.Devices[1].LoginOrigin = plan.Sites[0].Upstream
	if _, err := portalFiles(plan, data.cfg, []store.Node{data.nodes["east"].Node}); err == nil {
		t.Fatal("device login host also allowed as site upstream")
	}
}
