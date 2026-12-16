package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestNetworkInterfaceInventory(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "blue"), []byte("blue   VID: 24  REORDER_HDR: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	links := []net.Interface{
		{Name: "ens18.99", Flags: net.FlagUp}, {Name: "blue", Flags: net.FlagUp},
		{Name: "span"}, {Name: "loop", Flags: net.FlagLoopback}, {Name: "gone"}, {Name: "bad/path"},
	}
	addr := func(link *net.Interface) ([]net.Addr, error) {
		switch link.Name {
		case "blue":
			return []net.Addr{
				&net.IPNet{IP: net.ParseIP("192.0.2.25"), Mask: net.CIDRMask(24, 32)},
				&net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)},
			}, nil
		case "gone":
			return nil, errors.New("link disappeared")
		default:
			return nil, nil
		}
	}
	reports, truncated := describeInterfaces(links, addr, dir)
	if truncated || len(reports) != 3 {
		t.Fatalf("inventory = %#v, truncated %v", reports, truncated)
	}
	blue := reports[0]
	if blue.Name != "blue" || !blue.Up || blue.VLAN == nil || *blue.VLAN != 24 || strings.Join(blue.IPv4, ",") != "192.0.2.25/24" {
		t.Fatalf("VLAN inventory = %#v", blue)
	}
	if reports[1].Name != "ens18.99" || reports[1].VLAN != nil || reports[2].Name != "span" || reports[2].Up || len(reports[2].IPv4) != 0 {
		t.Fatalf("other interfaces = %#v", reports[1:])
	}
	if err := model.ValidateNodeInterfaces(reports); err != nil {
		t.Fatal(err)
	}
	empty, truncated := describeInterfaces(nil, addr, dir)
	if truncated || empty == nil || len(empty) != 0 {
		t.Fatalf("empty inventory = %#v, truncated %v", empty, truncated)
	}
}

func TestNetworkInterfaceInventoryLimits(t *testing.T) {
	links := make([]net.Interface, model.MaxNodeNetworkInterfaces+1)
	for i := range links {
		links[i].Name = fmt.Sprintf("eth%d", i)
	}
	addrs := make([]net.Addr, model.MaxNodeInterfaceIPv4+1)
	for i := range addrs {
		addrs[i] = &net.IPNet{IP: net.IPv4(192, 0, 2, byte(i+1)), Mask: net.CIDRMask(24, 32)}
	}
	collect := func(*net.Interface) ([]net.Addr, error) { return addrs, nil }
	dir := t.TempDir()
	limited, truncated := describeInterfaces(links, collect, dir)
	if !truncated || len(limited) != model.MaxNodeNetworkInterfaces || len(limited[0].IPv4) != model.MaxNodeInterfaceIPv4 {
		t.Fatal("inventory exceeded its reporting bounds")
	}
	_, truncated = describeInterfaces(links[:1], collect, dir)
	if !truncated {
		t.Fatal("address truncation went unreported")
	}
}
