package model

import "testing"

func TestDHCPNetworkConflicts(t *testing.T) {
	base := DHCPNetwork{ID: "a", Name: "office", Mode: "server", Interface: "eth1", PrimaryNode: "edge", CIDR: "10.0.0.0/24", PoolStart: "10.0.0.30", PoolEnd: "10.0.0.70", LeaseSeconds: 600}
	for _, c := range []struct {
		name string
		edit func(*DHCPNetwork)
	}{
		{"unknown mode", func(n *DHCPNetwork) { n.Mode = "forward" }},
		{"network address in pool", func(n *DHCPNetwork) { n.PoolStart = "10.0.0.0" }},
		{"broadcast address in pool", func(n *DHCPNetwork) { n.PoolEnd = "10.0.0.255" }},
		{"gateway in pool", func(n *DHCPNetwork) { n.Gateway = "10.0.0.40" }},
		{"untrusted relay", func(n *DHCPNetwork) { n.Mode = "relay"; n.PrimaryIP = "10.0.0.2" }},
		{"HA missing addresses", func(n *DHCPNetwork) { n.StandbyNode = "second" }},
		{"bad VLAN", func(n *DHCPNetwork) { n.VLAN = 4095 }},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := base
			c.edit(&n)
			if err := (DHCPConfig{Networks: []DHCPNetwork{n}}).Validate(); err == nil {
				t.Fatal("accepted invalid scope")
			}
		})
	}
	other := base
	other.ID = "b"
	other.PrimaryNode = "other"
	if err := (DHCPConfig{Networks: []DHCPNetwork{base, other}}).Validate(); err == nil {
		t.Fatal("permitted duplicate DHCP servers")
	}
	base.Mode, other.Mode = "mirror", "mirror"
	base.VLAN, other.VLAN = 5, 7
	if err := (DHCPConfig{Networks: []DHCPNetwork{base, other}}).Validate(); err != nil {
		t.Fatal("rejected separate mirror scopes", err)
	}
}

func TestDHCPMemberInterfaces(t *testing.T) {
	first := DHCPNetwork{ID: "one", Mode: "mirror", PrimaryNode: "a", StandbyNode: "b", Interface: "eth0", StandbyInterface: "eth1", CIDR: "192.0.2.0/24"}
	second := DHCPNetwork{ID: "two", Mode: "mirror", PrimaryNode: "b", Interface: "eth0", CIDR: "192.0.2.0/24"}
	if err := checkDHCPConflict(first, second); err != nil {
		t.Fatalf("same interface name on different nodes: %v", err)
	}
	second.Interface = "eth1"
	if err := checkDHCPConflict(first, second); err == nil {
		t.Fatal("accepted overlapping collectors on the same standby interface")
	}
	first.StandbyInterface = ""
	if first.InterfaceForNode("b") != first.Interface || first.InterfaceForNode("other") != "" {
		t.Fatal("legacy node binding resolved incorrectly")
	}
	first.Name = "one"
	first.StandbyNode = ""
	first.StandbyInterface = "eth9"
	if err := validateDHCPNetwork(first); err == nil {
		t.Fatal("accepted a standby interface without a standby node")
	}
}
