package sitenode

import (
	"encoding/json"
	"os"
	"testing"

	"halocta/internal/model"
)

func TestDHCPOptionsAreRenderedOnAssignedSubnet(t *testing.T) {
	a := model.DHCPNetwork{ID: "a", Mode: "server", Interface: "eth0", PrimaryNode: "n1", CIDR: "192.0.2.0/24", PoolStart: "192.0.2.10", PoolEnd: "192.0.2.20", LeaseSeconds: 300, Gateway: "192.0.2.1", DNS: []string{"192.0.2.2"}}
	b := a
	b.ID, b.Interface = "b", "eth1"
	b.CIDR, b.PoolStart, b.PoolEnd = "198.51.100.0/24", "198.51.100.10", "198.51.100.20"
	b.Gateway, b.DNS = "", nil
	b.Options = []model.DHCPOption{{Code: 43, Type: "hex", Value: "01 FF"}, {Code: 226, Type: "uint16", Value: "4660"}}
	stage := t.TempDir()
	config := model.DHCPConfig{Networks: []model.DHCPNetwork{a, b}}
	programs, err := PrepareDHCP(stage, stage, "n1", "", config)
	if err != nil {
		t.Fatal(err)
	}
	for _, program := range programs {
		if program.Name != "kea-dhcp4" {
			continue
		}
		raw, err := os.ReadFile(program.Config)
		if err != nil {
			t.Fatal(err)
		}
		var actual struct {
			DHCP4 struct {
				Def []struct {
					Code int
					Type string
				} `json:"option-def"`
				Subnets []struct {
					Options []struct {
						Code       int
						Name, Data string
						CSV        *bool `json:"csv-format"`
					} `json:"option-data"`
				} `json:"subnet4"`
			}
		}
		if err := json.Unmarshal(raw, &actual); err != nil {
			t.Fatal(err)
		}
		if len(actual.DHCP4.Def) != 1 || actual.DHCP4.Def[0].Code != 43 || actual.DHCP4.Def[0].Type != "binary" || len(actual.DHCP4.Subnets) != 2 {
			t.Fatal(actual)
		}
		legacy, added := actual.DHCP4.Subnets[0].Options, actual.DHCP4.Subnets[1].Options
		if len(legacy) != 2 || legacy[0].Name != "routers" || legacy[1].Name != "domain-name-servers" {
			t.Fatal(legacy)
		}
		if len(added) != 2 || added[0].Code != 43 || added[0].Data != "01ff" || added[0].CSV == nil || *added[0].CSV || added[1].Code != 226 || added[1].Data != "1234" {
			t.Fatal(added)
		}
		return
	}
	t.Fatal("Kea configuration missing")
}
