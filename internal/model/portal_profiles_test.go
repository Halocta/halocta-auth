package model

import (
	"slices"
	"testing"
)

func TestNormalizePortalOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"https://CAMPUS.Example:443": "https://campus.example",
		"https://office":             "https://office",
		"https://Guest.local:8843":   "https://guest.local:8843",
	} {
		if got, ok := NormalizePortalOrigin(raw); !ok || got != want {
			t.Errorf("NormalizePortalOrigin(%q) = %q, %v, want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{
		"", "guest.example", "http://guest.example", "https://guest.example/", "https://guest.example/path",
		"https://user@guest.example", "https://guest.example#fragment", "https://guest.example?",
		"https://localhost", "https://guest.localhost", "https://192.0.2.1", "https://[::1]", "https://127.1",
		"https://*.guest", "https://guest.", "https://guest:0", "https://guest:65536", "https://guest:",
		"https://guest;include", "https://$host", "https://guest%0a", "https://guest\r\n", "https://guest'host",
	} {
		if _, ok := NormalizePortalOrigin(raw); ok {
			t.Errorf("accepted unsafe or non-domain origin %q", raw)
		}
	}
}

func TestPortalOriginsPerProfile(t *testing.T) {
	const shared = "https://guest.example"
	root := PortalSettings{PortalOrigin: "https://office.local", Portals: []PortalSettings{
		{PortalName: "Branch", PortalPath: "branch"},
		{PortalName: "Campus", PortalPath: "campus", PortalOrigin: "https://office.local:8843", Disabled: true},
	}}
	if err := root.Validate(); err != nil {
		t.Fatal(err)
	}
	if root.OriginOr(shared) != root.PortalOrigin || root.Portals[0].OriginOr(shared) != shared {
		t.Fatal("a portal without a dedicated origin must inherit the shared listener")
	}
	for _, invalid := range []string{root.PortalOrigin, root.Portals[1].PortalOrigin, "https://Guest.local", "https://guest.local:443"} {
		root.Portals[0].PortalOrigin = invalid
		if err := root.Validate(); err == nil {
			t.Errorf("accepted duplicate or non-canonical value %q", invalid)
		}
	}
}

func TestPortalGatewaySelection(t *testing.T) {
	root := PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", Password: true, Portals: []PortalSettings{
		{PortalName: "Site", PortalPath: "site", PortalDevices: []string{"reception"}, Password: true},
		{PortalName: "Campus", PortalPath: "campus", SourceNetworks: []string{"192.0.2.0/24"}, Password: true},
		{PortalName: "Meeting", PortalPath: "meeting", SourceNetworks: []string{"192.0.2.64/26"}, PortalDevices: []string{"reception"}, Password: true},
	}}
	if err := root.Validate(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		for _, row := range []struct{ device, ip, want string }{
			{"reception", "192.0.2.123", "meeting"},
			{"branch", "192.0.2.123", "campus"},
			{"reception", "192.0.2.12", "campus"},
			{"reception", "198.51.100.1", "site"},
			{"branch", "198.51.100.1", "default"},
		} {
			if got := root.ForNetwork(row.device, "", row.ip); got != root.ByPath(row.want) {
				t.Errorf("device %s IP %s got %q, want %q", row.device, row.ip, got.Path(), row.want)
			}
		}
		slices.Reverse(root.Portals)
	}
}
