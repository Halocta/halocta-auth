package dhcpprofile

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/bpf"
	"halocta/internal/model"
)

func option(code byte, value []byte) []byte { return append([]byte{code, byte(len(value))}, value...) }
func packet(opts ...[]byte) []byte {
	b := make([]byte, 240)
	copy(b, []byte{1, 1, 6})
	copy(b[28:], []byte{2, 1, 2, 3, 4, 5})
	binary.BigEndian.PutUint32(b[236:], 0x63825363)
	b = append(b, 53, 1, 1)
	for _, o := range opts {
		b = append(b, o...)
	}
	return append(b, 255)
}

func TestDHCPRequest(t *testing.T) {
	b := packet(option(55, []byte{3, 1, 119}), option(52, []byte{3}), option(60, []byte("MSFT ")), option(50, []byte{192, 0, 2, 33}), option(82, []byte("private circuit ID")))
	copy(b[108:], append(option(60, []byte("5.0")), 255))
	copy(b[44:], append(option(12, []byte("desktop")), 255))
	e, ok := parseRequest(b)
	if !ok || e.MAC != "02:01:02:03:04:05" || e.IP != "" || e.Hostname != "desktop" || e.VendorClass != "MSFT 5.0" || e.OSFamily != "Windows" || e.DeviceType != "" || !slices.Equal(e.ParameterList, []int{3, 1, 119}) {
		t.Fatalf("unexpected result %#v, ok %v", e, ok)
	}
	// ciaddr is a client-asserted address on renewals; an option 50 request
	// or a DHCP server's offered address is never reported as a client address.
	copy(b[12:], []byte{192, 0, 2, 32})
	b[242] = 3
	e, ok = parseRequest(b)
	if !ok || e.IP != "192.0.2.32" {
		t.Fatal(e, ok)
	}
	for _, tc := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"reply", func(p []byte) []byte { p[0] = 2; return p }}, {"invalid hlen", func(p []byte) []byte { p[2] = 8; return p }},
		{"cookie", func(p []byte) []byte { p[236] = 0; return p }}, {"zero mac", func(p []byte) []byte { clear(p[28:34]); return p }},
		{"multicast mac", func(p []byte) []byte { p[28] = 1; return p }}, {"bad ciaddr", func(p []byte) []byte { p[12] = 224; return p }},
		{"no end", func(p []byte) []byte { return p[:len(p)-1] }}, {"truncated option", func(p []byte) []byte { return append(p[:len(p)-1], 55, 2, 1) }},
		{"duplicate type", func(p []byte) []byte { return append(p[:len(p)-1], 53, 1, 3, 255) }},
		{"DHCP ACK", func(p []byte) []byte { p[242] = 5; return p }}, {"bad overload", func(p []byte) []byte { p[108] = 255; p[44] = 99; p[45] = 255; return p }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, ok := parseRequest(tc.edit(bytes.Clone(b))); ok {
				t.Fatal("invalid request accepted")
			}
		})
	}
	e, ok = parseRequest(packet(option(12, []byte("unused\x00text")), option(60, []byte{255, 254})))
	if !ok || e.Hostname != "" || e.VendorClass != "" {
		t.Fatal(e, ok)
	}
}

func TestProfileEvidence(t *testing.T) {
	apple := []int{1, 121, 3, 6, 15, 108, 114, 119, 162, 252}
	for _, tc := range []struct {
		vendor, host string
		list         []int
		platform, os string
	}{
		{"android-dhcp-17", "iPhone", apple, "Android", "Android"}, {"dhcpcd", "iPhone", apple, "", ""},
		{"", "iPhone", apple, "Apple", ""}, {"", "renamed", apple, "Apple", ""}, {"", "", apple, "Apple", ""},
		{"", "iPad", []int{1, 121, 3, 6, 15, 114, 119, 252}, "Apple", ""}, {"", "MacBook", []int{1, 121, 3, 6, 15, 119, 252}, "Apple", ""},
		{"", "iPhone", []int{1, 3, 6}, "", ""}, {"", "iPhone", []int{1, 121, 3, 6, 15, 108, 114, 162, 119, 252}, "", ""},
		{"MSFT 5.0", "iPhone", apple, "", "Windows"}, {"", "", []int{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}, "", "Windows"},
	} {
		e := model.DHCPObservation{VendorClass: tc.vendor, Hostname: tc.host, ParameterList: tc.list}
		e.RefineFingerprint()
		e.RefineFingerprint()
		inferred := tc.platform != "" || tc.os != ""
		if e.Platform != tc.platform || e.OSFamily != tc.os || e.DeviceType != "" || (e.Confidence == "inferred") != inferred || (e.Evidence != "") != inferred {
			t.Fatalf("case %+v got %+v", tc, e)
		}
	}
	legacy := model.DHCPObservation{OSFamily: "iOS", DeviceType: "Phone", Confidence: "inferred", Evidence: "DHCP options 12 and 55: Apple product hostname and matching parameter order"}
	legacy.RefineFingerprint()
	if legacy.Platform != "Apple" || legacy.DeviceType != "" || legacy.OSFamily != "" {
		t.Fatal(legacy)
	}
}

func frame(payload []byte, tag ...uint16) []byte {
	off := 14 + 4*len(tag)
	b := make([]byte, off+24+8+len(payload))
	ip := b[off:]
	u := ip[24:]
	for i, v := range tag {
		typ := uint16(dot1Q)
		if i == 0 && len(tag) > 1 {
			typ = dot1AD
		}
		binary.BigEndian.PutUint16(b[12+4*i:], typ)
		binary.BigEndian.PutUint16(b[14+4*i:], v)
	}
	binary.BigEndian.PutUint16(b[off-2:], etherIPv4)
	ip[0] = 0x46
	ip[9] = 17
	copy(ip[12:], []byte{192, 0, 2, 1})
	binary.BigEndian.PutUint16(ip[2:], uint16(len(ip)))
	binary.BigEndian.PutUint16(u, 68)
	binary.BigEndian.PutUint16(u[2:], 67)
	binary.BigEndian.PutUint16(u[4:], uint16(len(u)))
	copy(u[8:], payload)
	return b
}

func TestCaptureFilterAndFrame(t *testing.T) {
	vm, err := bpf.NewVM(dhcpFilter())
	if err != nil {
		t.Fatal(err)
	}
	matches := func(b []byte) bool {
		t.Helper()
		n, err := vm.Run(b)
		if err != nil {
			t.Fatal(err)
		}
		return n != 0
	}
	p := packet()
	for _, tags := range [][]uint16{nil, {91}, {2060, 91}} {
		b := frame(p, tags...)
		d, ok := ethernetDatagram(b, 59)
		vlan := 59
		if len(tags) > 0 {
			vlan = 91
		}
		if !matches(b) || !ok || d.vlan != vlan || d.src.String() != "192.0.2.1" || !bytes.Equal(d.payload, p) {
			t.Fatalf("tag stack %v failed", tags)
		}
	}
	b := frame(p)
	for _, b := range [][]byte{frame(p, 1, 2, 3), b[:20], b[:100],
		func() []byte { a := bytes.Clone(b); a[23] = 6; return a }(),
		func() []byte { a := bytes.Clone(b); a[20] = 0x20; return a }(),
		func() []byte { a := bytes.Clone(b); a[39] = 69; return a }(),
		func() []byte { a := bytes.Clone(b); a[41] = 68; return a }(),
		func() []byte { a := bytes.Clone(b); a[46] = 2; return a }(),
		func() []byte { a := bytes.Clone(b); a[46+236] = 0; return a }(),
	} {
		if matches(b) {
			t.Fatal("kernel filter delivered unrelated/fragmented/non-client traffic")
		}
	}
	b[43] = 255
	if _, ok := ethernetDatagram(b, 0); ok {
		t.Fatal("UDP/IP lengths disagree")
	}
}

func TestConfigRouting(t *testing.T) {
	a := Input{Mode: "relay", Network: "first", Generation: 2, Subnet: "192.0.2.0/24", Interface: "lo", Listen: "127.0.0.1:1067", Relay: []string{"198.51.100.9"}}
	b := a
	b.Network = "second"
	b.Subnet = "192.0.3.0/24"
	c := Config{Inputs: []Input{a, b}}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	gs := c.groups()
	if len(gs) != 1 {
		t.Fatal("relay socket not shared")
	}
	sender := netip.MustParseAddr("198.51.100.9")
	e := model.DHCPObservation{Relay: "192.0.3.1"}
	found, ok := gs[0].match(e, sender, 0)
	if !ok || found.Network != "second" {
		t.Fatal(found, ok)
	}
	if _, ok = gs[0].match(e, netip.MustParseAddr(e.Relay), 0); ok {
		t.Fatal("trusted giaddr substituted for UDP sender")
	}
	e.IP = "192.0.2.32"
	if _, ok = gs[0].match(e, sender, 0); ok {
		t.Fatal("wrong client subnet")
	}
	e.IP = ""
	e.Relay = ""
	if _, ok = gs[0].match(e, sender, 0); ok {
		t.Fatal("relay request missing giaddr")
	}
	for _, raw := range []string{`{}`, `{"inputs":[]}{}`, `{"inputs":[],"typo":1}`, `{"inputs":[{"mode":"relay","interface":"*"}]}`} {
		if _, err := ReadConfig(strings.NewReader(raw)); err == nil {
			t.Fatalf("bad config accepted %s", raw)
		}
	}
	a.Mode = "mirror"
	a.VLAN = 23
	a.Listen = ""
	a.Relay = nil
	b = a
	b.Network = "second"
	b.VLAN = 24
	c = Config{Inputs: []Input{a, b}}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	gs = c.groups()
	found, ok = gs[0].match(e, sender, 24)
	if !ok || found.Network != "second" || !gs[0].promisc {
		t.Fatal(found, ok)
	}
	if _, ok := gs[0].match(e, sender, 0); ok {
		t.Fatal("untagged frame associated with tagged scope")
	}
	a.Mode = "server"
	c = Config{Inputs: []Input{a}}
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.groups()[0].match(e, sender, 0); !ok {
		t.Fatal("server VLAN interface can receive untagged requests")
	}
	e.Relay = "192.0.2.1"
	if _, ok := c.groups()[0].match(e, sender, 0); ok {
		t.Fatal("direct server scope accepted request from unconfigured relay")
	}
}
