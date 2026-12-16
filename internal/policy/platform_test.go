package policy

import (
	"halocta/internal/model"
	"testing"
)

func TestPlatformScopeAppliesOutsideRuleLogic(t *testing.T) {
	cfg := model.Config{
		Devices: []model.Device{{Name: "firewall-a", Vendor: "fortigate"}, {Name: "firewall-b", Vendor: "fortinet"}, {Name: "sw", Vendor: "cisco"}},
		Policies: []model.Policy{{Name: "chosen", Enabled: true, Allow: true, Match: model.Match{
			TacacsPlatform: "fortinet", TacacsDevices: []string{"firewall-a"}, Protocol: "tacacs", Usernames: []string{"staff"}, Logic: "1 or 2",
		}}},
	}
	wire := SitePlatformScopes(cfg)
	if wire.Policies[0].Match.TacacsPlatform != "" || cfg.Policies[0].Match.TacacsPlatform != "fortinet" {
		t.Fatal("derived snapshot must leave stored scope intact")
	}
	for _, engine := range []*Engine{New(cfg.Policies, Refs{Devices: cfg.Devices}), New(wire.Policies, Refs{})} {
		for _, tc := range []struct {
			device, protocol string
			grant            bool
		}{
			{"firewall-a", "tacacs", true}, {"firewall-b", "tacacs", false}, {"sw", "tacacs", false}, {"", "tacacs", false}, {"firewall-a", "radius", false},
		} {
			if got := engine.Evaluate(Request{Username: "staff", Device: tc.device, Protocol: tc.protocol}).Allowed; got != tc.grant {
				t.Fatalf("%+v got %t", tc, got)
			}
		}
	}
	cfg.Devices = nil
	if New(cfg.Policies, Refs{}).Evaluate(Request{Username: "staff", Protocol: "tacacs"}).Allowed {
		t.Fatal("empty platform matched unknown client")
	}
}
