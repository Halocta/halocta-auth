package model

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestDHCPOptionWireValues(t *testing.T) {
	for _, tc := range []struct {
		o    DHCPOption
		wire string
	}{
		{DHCPOption{15, "string", "lab.example"}, "6c61622e6578616d706c65"},
		{DHCPOption{42, "ipv4-address-list", "192.0.2.1， 192.0.2.2"}, "c0000201c0000202"},
		{DHCPOption{43, "hex", "F1:04:c0:00:02:01"}, "f104c0000201"},
		{DHCPOption{67, "string", "pxe,x"}, "7078652c78"},
		{DHCPOption{150, "ipv4-address-list", "198.51.100.7"}, "c6336407"},
		{DHCPOption{224, "ipv4-address", "192.0.2.12"}, "c000020c"},
		{DHCPOption{225, "uint8", "255"}, "ff"},
		{DHCPOption{226, "uint16", "258"}, "0102"},
		{DHCPOption{227, "uint32", "4294967295"}, "ffffffff"},
		{DHCPOption{228, "hex", "00 01 FF"}, "0001ff"},
		{DHCPOption{254, "hex", "0x0102"}, "0102"},
	} {
		n := DHCPNetwork{Mode: "server", Options: []DHCPOption{tc.o}}
		encoded, err := n.WireOptions()
		if err != nil || len(encoded) != 1 || encoded[0].Code != tc.o.Code || hex.EncodeToString(encoded[0].Data) != tc.wire {
			t.Errorf("%+v: encoded %+v, err %v; want %s", tc.o, encoded, err, tc.wire)
		}
	}
}

func TestDHCPOptionsRejectInvalidPayloads(t *testing.T) {
	for _, o := range []DHCPOption{
		{0, "uint8", "1"}, {255, "uint8", "1"}, {1, "ipv4-address", "192.0.2.1"},
		{3, "ipv4-address", "192.0.2.1"}, {51, "uint32", "120"}, {82, "string", "a"},
		{15, "string", "a..b"}, {15, "string", "domain/part"}, {42, "string", "192.0.2.1"},
		{42, "ipv4-address-list", "224.0.0.1"}, {42, "ipv4-address-list", "192.0.2.1,192.0.2.1"},
		{224, "ipv4-address-list", "::1"}, {224, "ipv4-address", "192.0.2.1 192.0.2.2"},
		{224, "uint8", "256"}, {224, "uint16", "-1"}, {224, "uint32", "4294967296"},
		{224, "string", "bad\x00text"}, {224, "string", " "}, {224, "hex", "FFF"},
		{224, "hex", " FFFF:01 "}, {224, "hex", ""}, {224, "shell", "data"},
		{224, "hex", "aa::bb"}, {224, "hex", "aa:"},
		{26, "uint8", "42"}, {44, "hex", "c0:00"}, {19, "uint8", "3"},
		{224, "hex", strings.Repeat("ab", 256)},
	} {
		if _, err := (DHCPNetwork{Mode: "server", Options: []DHCPOption{o}}).WireOptions(); err == nil {
			t.Errorf("accepted %+v", o)
		}
	}
	option := DHCPOption{66, "string", "tftp.example"}
	for _, scope := range []DHCPNetwork{
		{Mode: "server", Options: []DHCPOption{option, option}},
		{Mode: "mirror", Options: []DHCPOption{option}},
		{Mode: "relay", Options: []DHCPOption{option}},
		{Mode: "disabled", PausedMode: "mirror", Options: []DHCPOption{option}},
	} {
		if _, err := scope.WireOptions(); err == nil {
			t.Errorf("accepted %+v", scope)
		}
	}
}

func TestDHCPPausedPurpose(t *testing.T) {
	n := DHCPNetwork{ID: "lab", Name: "Lab", Mode: "disabled"}
	for _, mode := range []string{"", "server", "relay", "mirror"} {
		n.PausedMode = mode
		if err := (DHCPConfig{Networks: []DHCPNetwork{n}}).Validate(); err != nil {
			t.Fatalf("disabled purpose %q: %v", mode, err)
		}
	}
	n.PausedMode = "invalid"
	if err := (DHCPConfig{Networks: []DHCPNetwork{n}}).Validate(); err == nil {
		t.Fatal("accepted invalid paused mode")
	}
	n.Mode, n.PausedMode = "mirror", "mirror"
	n.Interface, n.PrimaryNode, n.CIDR = "eth0", "n1", "192.0.2.0/24"
	if err := (DHCPConfig{Networks: []DHCPNetwork{n}}).Validate(); err == nil {
		t.Fatal("accepted a paused purpose on an active scope")
	}
}
