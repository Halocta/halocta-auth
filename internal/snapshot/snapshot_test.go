package snapshot

import (
	"context"
	"slices"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/policy"
)

func TestDeviceByIPLongestPrefix(t *testing.T) {
	s, err := Build(1, model.Config{Devices: []model.Device{
		{Name: "lab", IP: "10.0.0.0/8"},
		{Name: "branch", IP: "10.1.0.0/16"},
		{Name: "core-sw", IP: "10.1.2.3"},
	}})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	cases := []struct {
		ip   string
		want string
	}{
		{"10.1.2.3", "core-sw"}, // exact beats every CIDR
		{"10.1.9.9", "branch"},  // /16 beats /8
		{"10.9.9.9", "lab"},     // /8 fallback
		{"192.0.2.1", ""},       // no match
		{"not-an-ip", ""},
	}
	for _, tc := range cases {
		dev, entry, ok := s.DeviceByIP(tc.ip)
		if tc.want == "" {
			if ok {
				t.Errorf("DeviceByIP(%s) = %q, want none", tc.ip, dev.Name)
			}
			continue
		}
		if !ok || dev.Name != tc.want || entry.Name != tc.want {
			t.Errorf("DeviceByIP(%s) = %q / %q ok=%v, want %q", tc.ip, dev.Name, entry.Name, ok, tc.want)
		}
	}
}

// A device with several authentication addresses is one device to a policy
// naming it, from each of them; a policy naming an address by its own name
// still holds for that address alone; and the keys stay the address's.
func TestDeviceWithAddressesIsOneDevice(t *testing.T) {
	devices := []model.Device{
		{Name: "FW-01", IP: "192.0.2.20", Vendor: "fortinet", Groups: []string{"edge"},
			AuthProtocols: []string{"radius"}, RadiusSecret: "office"},
		{Name: "FW-01@192.0.2.21", ParentDevice: "FW-01", IP: "192.0.2.21", AddressDescription: "运维 VRF",
			AuthProtocols: []string{"tacacs"}, TacacsKey: "ops"},
	}
	build := func(policies ...model.Policy) *Snapshot {
		t.Helper()
		s, err := Build(1, model.Config{Devices: devices})
		if err != nil {
			t.Fatalf("build: %v", err)
		}
		s.Policies = policy.New(policies, policy.Refs{Devices: devices})
		return s
	}
	rule := func(name string, priority int, devices ...string) model.Policy {
		return model.Policy{Name: name, Priority: priority, Enabled: true, Allow: true, Match: model.Match{Devices: devices}}
	}
	s := build(rule("edge", 1, "FW-01"), rule("legacy-name", 2, "FW-01@192.0.2.21"))
	for _, tc := range []struct{ ip, device, entry string }{
		{"192.0.2.20", "FW-01", "FW-01"},
		{"192.0.2.21", "FW-01", "FW-01@192.0.2.21"},
	} {
		device, entry, ok := s.DeviceByIP(tc.ip)
		if !ok || device.Name != tc.device || entry.Name != tc.entry || device.Vendor != "fortinet" || !slices.Equal(device.Groups, []string{"edge"}) {
			t.Fatalf("DeviceByIP(%s) = %q / %q ok=%v vendor=%q groups=%v", tc.ip, device.Name, entry.Name, ok, device.Vendor, device.Groups)
		}
		req := policy.Request{Device: device.Name, DeviceEntry: entry.Name, DeviceGroups: device.Groups}
		if got := s.Policies.Evaluate(req).PolicyName; got != "edge" {
			t.Errorf("from %s: policy %q, want edge", tc.ip, got)
		}
	}
	device, entry, _ := s.DeviceByIP("192.0.2.21")
	if got := s.Policies.Evaluate(policy.Request{Device: device.Name, DeviceEntry: entry.Name}).PolicyName; got != "edge" {
		t.Errorf("the address's own name outranks the device's: %q", got)
	}
	// A policy that names one address by its own name — as written while it
	// stood for a device of its own — holds for that address, and only it.
	named := build(rule("legacy-name", 1, "FW-01@192.0.2.21"))
	if got := named.Policies.Evaluate(policy.Request{Device: device.Name, DeviceEntry: entry.Name}).PolicyName; got != "legacy-name" {
		t.Errorf("policy naming the address from it: %q, want legacy-name", got)
	}
	if got := named.Policies.Evaluate(policy.Request{Device: "FW-01", DeviceEntry: "FW-01"}).PolicyName; got != "" {
		t.Errorf("policy naming the address from the other one: %q, want none", got)
	}
	if got := named.Policies.Evaluate(policy.Request{Device: "FW-01@192.0.2.21"}).PolicyName; got != "legacy-name" {
		t.Errorf("a request named by the address alone: %q, want legacy-name", got)
	}
	// The keys are the address's own, and the protocol limit is kept: the
	// RADIUS-only address cannot take TACACS+ from its device's other one.
	if keys, _, _ := s.DeviceKeys("192.0.2.21"); string(keys.Key) != "ops" {
		t.Errorf("keys of 192.0.2.21 = %q, want ops", keys.Key)
	}
	if keys, name, found := s.DeviceKeys("192.0.2.20"); !found || name != "FW-01" || !keys.Blocked {
		t.Errorf("keys of 192.0.2.20 = %+v %q %v, want blocked on its own entry", keys, name, found)
	}
	if s.RadiusSecretFor("192.0.2.21") != "" || !s.RadiusBlocked("192.0.2.21") || s.RadiusSecretFor("192.0.2.20") != "office" {
		t.Error("RADIUS is not kept to the address that has it")
	}
}

func TestBuildRejectsBadDeviceIP(t *testing.T) {
	if _, err := Build(1, model.Config{Devices: []model.Device{{Name: "bad", IP: "10.0.0.999"}}}); err == nil {
		t.Fatal("invalid device IP accepted")
	}
}

func TestManagerSwapAndDefault(t *testing.T) {
	var m Manager
	// Before any load: deny-all snapshot.
	if _, ok := m.Get().Users.Lookup("alice"); ok {
		t.Fatal("fresh manager should expose users")
	}

	priv := 15
	if err := m.Load(2, model.Config{
		Users:    []model.User{{Username: "alice", Hash: "x"}},
		Policies: []model.Policy{{Name: "p", Priority: 1, Enabled: true, Allow: true, Outputs: model.Outputs{PrivLvl: &priv}}},
	}); err != nil {
		t.Fatalf("load: %v", err)
	}
	s := m.Get()
	if _, ok := s.Users.Lookup("alice"); !ok {
		t.Fatal("alice missing after load")
	}
	if s.Version != 2 {
		t.Fatalf("version = %d, want 2", s.Version)
	}
	if res := s.Policies.Evaluate(policy.Request{Username: "alice"}); !res.Allowed {
		t.Fatal("policy missing after load")
	}
}

// TestCanonicalUsername pins the realm fallback: platforms append their
// AAA domain to the username (Huawei sends "user@default_admin"). The
// exact name wins when it exists; otherwise the part before "@" is used
// when that account exists; unknown names are returned unchanged.
func TestCanonicalUsername(t *testing.T) {
	s, err := Build(1, model.Config{Users: []model.User{
		{Username: "netops"}, {Username: "alice@corp.example"},
	}})
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	ctx := context.Background()
	cases := []struct{ in, want string }{
		{"netops", "netops"},                             // no realm: untouched
		{"netops@default_admin", "netops"},               // realm stripped
		{"alice@corp.example", "alice@corp.example"},     // exact UPN-style name wins
		{"alice", "alice"},                               // local part has no account
		{"nobody@default_admin", "nobody@default_admin"}, // unknown either way
		{"@default_admin", "@default_admin"},             // empty local part
	}
	for _, tc := range cases {
		if got := s.Directory.Canonical(ctx, tc.in); got != tc.want {
			t.Errorf("Canonical(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestZoneResolution: a user's zone is their own when set, else that of the
// first of their groups (membership order) that sets one. An unset or
// unusable zone counts as no zone.
func TestZoneResolution(t *testing.T) {
	dir := NewDirectory(model.Config{
		Users: []model.User{
			{Username: "own", TZ: "America/New_York", Groups: []string{"cn"}},
			{Username: "inherit", Groups: []string{"none", "us", "cn"}},
			{Username: "bare"},
			{Username: "broken", TZ: "Mars/Olympus", Groups: []string{"cn"}},
			{Username: "nogroup", TZ: "Asia/Shanghai"},
		},
		UserGroups: []model.UserGroup{
			{Name: "cn", TZ: "Asia/Shanghai"},
			{Name: "us", TZ: "America/New_York"},
			{Name: "none"},
			{Name: "nowhere", TZ: "Mars/Olympus"},
		},
	})
	for _, tc := range []struct{ user, zone string }{
		{"own", "America/New_York"},     // their own wins over the group's
		{"inherit", "America/New_York"}, // first group with a zone, skipping "none"
		{"bare", ""},                    // nothing set anywhere
		{"broken", "Asia/Shanghai"},     // unusable own zone falls back to the group's
		{"nogroup", "Asia/Shanghai"},    // own zone without any group zone
	} {
		res, ok := dir.Lookup(context.Background(), tc.user)
		if !ok {
			t.Fatalf("%s: lookup failed", tc.user)
		}
		if got := zoneName(res.Loc); got != tc.zone {
			t.Errorf("%s: zone = %q, want %q", tc.user, got, tc.zone)
		}
	}
	// A directory user (no record of their own) gets the zone of the groups
	// passed in, and Zone tolerates surrounding blanks.
	if got := zoneName(dir.Zone(" America/New_York ", nil)); got != "America/New_York" {
		t.Errorf("Zone with blanks = %q", got)
	}
	if got := zoneName(dir.Zone("Mars/Olympus", []string{"nowhere"})); got != "" {
		t.Errorf("unusable zones must resolve to none, got %q", got)
	}
}

func zoneName(loc *time.Location) string {
	if loc == nil {
		return ""
	}
	return loc.String()
}

// TestDeviceKeys: a device's own key comes first, then that of the range
// it is in — whichever way round they were entered; an entry without a
// key does not stand in the way of a wider one that has; and while a
// change of key is under way, the key before this one comes with it. A
// site adds no key of its own (docs/design.md, section 3.3).
func TestDeviceKeys(t *testing.T) {
	device := model.Device{Name: "sw1", IP: "10.0.0.1", TacacsKey: "device-key"}
	ranged := model.Device{Name: "floor", IP: "10.0.0.0/24", TacacsKey: "range-key"}
	named := model.Device{Name: "sw9", IP: "10.0.0.9"}
	for name, devices := range map[string][]model.Device{
		"range first":  {ranged, named, device},
		"device first": {device, named, ranged},
	} {
		s, err := Build(1, model.Config{Devices: devices, Site: &model.SiteSettings{}})
		if err != nil {
			t.Fatal(err)
		}
		if keys, dev, known := s.DeviceKeys("10.0.0.1"); string(keys.Key) != "device-key" || dev != "sw1" || !known {
			t.Errorf("%s: a device with its own key = %q %q %v", name, keys.Key, dev, known)
		}
		if keys, dev, known := s.DeviceKeys("10.0.0.9"); string(keys.Key) != "range-key" || dev != "floor" || !known {
			t.Errorf("%s: a device without one, in a keyed range = %q %q %v", name, keys.Key, dev, known)
		}
		if keys, dev, known := s.DeviceKeys("10.0.0.200"); string(keys.Key) != "range-key" || dev != "floor" || !known {
			t.Errorf("%s: an address nobody entered, in a keyed range = %q %q %v", name, keys.Key, dev, known)
		}
		if _, _, known := s.DeviceKeys("10.0.1.1"); known {
			t.Errorf("%s: an address outside every entry is known", name)
		}
	}

	// The key before the current one, while the device is moved over.
	until := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	moving := device
	moving.TacacsKeyInfo = &model.KeyInfo{Rotation: &model.KeyRotation{Previous: "old-key", PreviousUntil: until}}
	s, err := Build(3, model.Config{Devices: []model.Device{moving}})
	if err != nil {
		t.Fatal(err)
	}
	if keys, _, _ := s.DeviceKeys("10.0.0.1"); string(keys.Previous) != "old-key" || !keys.PreviousUntil.Equal(until) {
		t.Errorf("a change under way = previous %q until %v", keys.Previous, keys.PreviousUntil)
	}

	plain, _ := Build(2, model.Config{})
	if _, _, known := plain.DeviceKeys("10.0.0.9"); known {
		t.Error("with nothing entered, an address is known")
	}
	if _, _, known := plain.DeviceKeys("not an address"); known {
		t.Error("an address that does not read is known")
	}
}
