package devmgmt

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The configuration excerpts below are what the four platforms printed
// on real devices, with the keys as they were.

func TestPlanIOS(t *testing.T) {
	current := "tacacs server halocta\n address ipv4 198.51.100.7\n key old-key\n timeout 5\n" +
		"tacacs server other\n address ipv4 10.9.9.9\n key another-key\n" +
		"aaa group server tacacs+ HALOCTA\n server name halocta"
	got, err := planIOS(current, []string{"198.51.100.7"}, "NEW")
	if err != nil || !slices.Equal(got, []string{"tacacs server halocta", "key NEW"}) {
		t.Errorf("named servers: %q, %v", got, err)
	}
	// The older syntax, everything on one line: the other options stay.
	old := "tacacs-server host 198.51.100.7 key 7 000000000000 timeout 5 single-connection\ntacacs-server host 10.9.9.9 key another-key"
	got, err = planIOS(old, []string{"198.51.100.7"}, "NEW")
	if err != nil || !slices.Equal(got, []string{"tacacs-server host 198.51.100.7 timeout 5 single-connection key NEW"}) {
		t.Errorf("one-line servers: %q, %v", got, err)
	}
	if _, err := planIOS(old, []string{"198.51.100.8"}, "NEW"); !errors.Is(err, ErrNoEntry) {
		t.Errorf("no entry for the address = %v, want ErrNoEntry", err)
	}
	// Both kinds, for one address: both get it.
	both := current + "\ntacacs-server host 198.51.100.7 key old-key"
	got, err = planIOS(both, []string{"198.51.100.7"}, "NEW")
	if err != nil || len(got) != 3 || !strings.HasSuffix(got[2], "key NEW") {
		t.Errorf("both kinds: %q, %v", got, err)
	}
}

func TestPlanNXOS(t *testing.T) {
	config := "tacacs-server host 198.51.100.7 key 7 \"example-old-key\"\n" +
		"aaa group server tacacs+ HALOCTA\n  server 198.51.100.7\n"
	got, err := planNXOS(config, []string{"198.51.100.7"}, "NEW")
	if err != nil || !slices.Equal(got, []string{"tacacs-server host 198.51.100.7 key NEW"}) {
		t.Errorf("plan = %q, %v", got, err)
	}
	if _, err := planNXOS(config, []string{"10.9.9.9"}, "NEW"); !errors.Is(err, ErrNoEntry) {
		t.Errorf("another address = %v, want ErrNoEntry", err)
	}
}

func TestPlanASA(t *testing.T) {
	config := "aaa-server HALOCTA protocol tacacs+\naaa-server HALOCTA (inside) host 198.51.100.7\naaa-server RADIUS (mgmt) host 10.9.9.9"
	got, err := planASA(config, []string{"198.51.100.7"}, "NEW")
	if err != nil || !slices.Equal(got, []string{"aaa-server HALOCTA (inside) host 198.51.100.7", "key NEW"}) {
		t.Errorf("plan = %q, %v", got, err)
	}
	if countEntries(got, "NEW") != 1 {
		t.Errorf("entries = %d, want 1", countEntries(got, "NEW"))
	}
}

func TestPlanHuawei(t *testing.T) {
	// As a CE6800 prints it: the template's key on its own line, and the
	// lines of the blocks that follow indented further.
	config := "hwtacacs enable\nhwtacacs server template halocta\n" +
		" hwtacacs server authentication 198.51.100.7\n" +
		" hwtacacs server source-ip 192.168.100.58\n" +
		" hwtacacs server shared-key cipher %^%#1S7jA$|kPDb%^%#\n" +
		"  authentication-mode hwtacacs local\n" +
		"  hwtacacs server halocta\n"
	got, err := planHuawei(config, []string{"198.51.100.7"}, "NEW")
	want := []string{"system-view", "hwtacacs server template halocta", "hwtacacs server shared-key cipher NEW"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("the template's key: %q, %v", got, err)
	}
	// A key on the server's own line: that line, with the key changed.
	config = "hwtacacs server template halocta\n hwtacacs server authentication 198.51.100.7 vpn-instance mgmt shared-key cipher %^%#x%^%#\n"
	got, err = planHuawei(config, []string{"198.51.100.7"}, "NEW")
	want = []string{"system-view", "hwtacacs server template halocta",
		"hwtacacs server authentication 198.51.100.7 vpn-instance mgmt shared-key cipher NEW"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("a server's own key: %q, %v", got, err)
	}
	// An older VRP's spelling; a template with no key anywhere gets the
	// template's.
	got, err = planHuawei("hwtacacs-server template halocta\n hwtacacs-server authentication 198.51.100.7\n", []string{"198.51.100.7"}, "NEW")
	if err != nil || !slices.Equal(got, []string{"system-view", "hwtacacs-server template halocta", "hwtacacs-server shared-key cipher NEW"}) {
		t.Errorf("older spelling: %q, %v", got, err)
	}
	if _, err := planHuawei(config, []string{"10.9.9.9"}, "NEW"); !errors.Is(err, ErrNoEntry) {
		t.Errorf("another address = %v, want ErrNoEntry", err)
	}
}

func TestDetect(t *testing.T) {
	for version, want := range map[string]Platform{
		"Cisco IOS Software, vios_l2 Software (VIOSL2_ADVENTERPRISEK9_M), Version 15.2(202)…":              IOS,
		"Cisco IOS XE Software, Version 17.09.04a":                                                         IOS,
		"Cisco Nexus Operating System (NX-OS) Software\nSystem version: 9.3(10)":                           NXOS,
		"Cisco Adaptive Security Appliance Software Version 9.1(5)16":                                      ASA,
		"Huawei Versatile Routing Platform Software\nVRP (R) software, Version 8.180 (CE6800 V200R005C10)": Huawei,
		"Linux 5.15": "",
	} {
		if got := Detect(version); got != want {
			t.Errorf("Detect(%.40s) = %q, want %q", version, got, want)
		}
	}
}

// TestRejected: how the devices say no — as they did on real ones. A probe
// that is refused by the platform, which is what a probe is for, is not
// the device refusing.
func TestRejected(t *testing.T) {
	for _, out := range []string{
		"% Invalid command at '^' marker.",
		"Error: Unrecognized command found at '^' position.",
		"ERROR: % Invalid input detected at '^' marker.",
		"% Authorization failed.",
		"% Permission denied for the role",
		"Command authorization failed",
		"                ^\n% Incomplete command at '^' marker",
		"Line has invalid autocommand `reload`\n\n% Authorization denied.",
	} {
		if !rejected(out) {
			t.Errorf("not taken for a refusal: %q", out)
		}
	}
	for _, out := range []string{
		"Authentication Failed",
		"User was authenticated? No",
		"Building configuration...\n[OK]",
		"Configuration file had been saved successfully",
		"Commit Successful",
		"Copying configuration\n[OK]",
	} {
		if rejected(out) {
			t.Errorf("taken for a refusal: %q", out)
		}
	}
}

// TestMask: what is kept of the commands never holds the key.
func TestMask(t *testing.T) {
	const key = "s3cret-KEY-24chars-long"
	for _, cmd := range []string{
		"key " + key,
		"tacacs-server host 198.51.100.7 key " + key,
		"tacacs-server host 198.51.100.7 timeout 5 key " + key,
		"hwtacacs server shared-key cipher " + key,
		"hwtacacs server authentication 198.51.100.7 vpn-instance mgmt shared-key cipher " + key,
	} {
		if got := mask(cmd, key); strings.Contains(got, key) {
			t.Errorf("%q keeps the key: %q", cmd, got)
		}
	}
	// And what is said of a refusal with it.
	err := refused("tacacs-server host 198.51.100.7 key "+key, "% Permission denied for the role", key)
	var r refusal
	if !errors.As(err, &r) || strings.Contains(err.Error(), key) || refusedCommand(err) != "tacacs-server host 198.51.100.7 key ******" {
		t.Errorf("refused = %v", err)
	}
	if !errors.Is(err, ErrRejected) {
		t.Error("a refusal is not ErrRejected")
	}
}

// TestPlatformWays: a change takes effect as it is made on the Cisco
// platforms, and only once committed on Huawei's current VRP; it is saved
// everywhere, each in its own words.
func TestPlatformWays(t *testing.T) {
	for _, p := range Platforms {
		d := drivers[p]
		if d.save == "" || d.read == "" || d.plan == nil || d.apply == nil {
			t.Errorf("%s: a step is missing: %+v", p, d)
		}
	}
	if drivers[IOS].commit != nil || drivers[NXOS].commit != nil || drivers[ASA].commit != nil {
		t.Error("a Cisco platform is made to commit")
	}
	if drivers[Huawei].commit == nil {
		t.Error("Huawei's current VRP is not committed")
	}
	if drivers[Huawei].probe != nil {
		t.Error("VRP has no command to make it send a login in every version")
	}
	// The probes, and that the ASA's is left out where its line is short.
	asa := drivers[ASA].probe([]string{"aaa-server HALOCTA (inside) host 198.51.100.7", "key x"}, false)
	if !strings.HasPrefix(asa, "test aaa-server authentication HALOCTA host 198.51.100.7 "+probeUser+" ") || len(asa) > 78 {
		t.Errorf("the ASA's probe = %q", asa)
	}
	long := []string{"aaa-server A-VERY-LONG-GROUP-NAME-INDEED-32CH (inside) host 10.10.10.10", "key x"}
	if drivers[ASA].probe(long, true) != "" {
		t.Error("a probe too long for the ASA's line was not left out")
	}
	for _, p := range []Platform{IOS, NXOS} {
		probe := drivers[p].probe(nil, false)
		if !strings.Contains(probe, " "+probeUser+" ") || strings.Contains(probe, "\n") {
			t.Errorf("%s's probe = %q", p, probe)
		}
	}
}

// TestServers: what each platform has as TACACS+ servers, in the order its
// configuration lists them — a primary and a backup where it has them —
// and nothing that is not one.
func TestServers(t *testing.T) {
	for name, tc := range map[string]struct {
		platform Platform
		config   string
		want     []string
	}{
		"IOS: a named server and an older one-line one": {IOS,
			"tacacs server halocta\n address ipv4 10.0.0.1\n key old\n timeout 5\n" +
				"radius server rad\n address ipv4 10.9.9.9\n key rsecret\n" +
				"tacacs-server host 10.0.0.2 timeout 5\n tacacs-server host 10.0.0.2 key x\n",
			[]string{"10.0.0.1", "10.0.0.2"}},
		"NX-OS": {NXOS, "tacacs-server host 10.0.0.1 key 7 \"a\"\ntacacs-server host 10.0.0.2 key 7 \"b\"\n",
			[]string{"10.0.0.1", "10.0.0.2"}},
		"ASA: a TACACS+ group's hosts, not a RADIUS group's": {ASA,
			"aaa-server HALOCTA protocol tacacs+\naaa-server HALOCTA (inside) host 10.0.0.1\n" +
				"aaa-server HALOCTA (inside) host 10.0.0.2\n" +
				"aaa-server RADIUS protocol radius\naaa-server RADIUS (mgmt) host 10.9.9.9\n",
			[]string{"10.0.0.1", "10.0.0.2"}},
		"Huawei: a template's three lines, a secondary, and not its source address": {Huawei,
			"hwtacacs enable\nhwtacacs server template halocta\n" +
				" hwtacacs server authentication 10.0.0.1\n hwtacacs server authentication 10.0.0.2 secondary\n" +
				" hwtacacs server authorization 10.0.0.1 vpn-instance mgmt\n" +
				" hwtacacs server accounting 10.0.0.1\n hwtacacs server source-ip 10.20.30.40\n" +
				" hwtacacs server shared-key cipher %^%#x%^%#\n" +
				"  hwtacacs server halocta\n",
			[]string{"10.0.0.1", "10.0.0.2"}},
	} {
		t.Run(name, func(t *testing.T) {
			got := drivers[tc.platform].servers(tc.config)
			if !slices.Equal(got, tc.want) {
				t.Errorf("servers = %q, want %q", got, tc.want)
			}
		})
	}
	// And the key goes only into a TACACS+ group's entries on an ASA.
	plan, err := planASA("aaa-server T protocol tacacs+\naaa-server T (in) host 10.0.0.1\n"+
		"aaa-server R protocol radius\naaa-server R (in) host 10.9.9.9\n", []string{"10.0.0.1", "10.9.9.9"}, "NEW")
	if err != nil || !slices.Equal(plan, []string{"aaa-server T (in) host 10.0.0.1", "key NEW"}) {
		t.Errorf("planASA = %q, %v: it touched a RADIUS group", plan, err)
	}
}

// TestOnlyThePlatformssEntries: a device with two servers — the primary
// and a backup — has the key put into both when both are the platform's,
// into one when the other is someone else's, and the report says which.
func TestOnlyThePlatformsEntries(t *testing.T) {
	config := "tacacs-server host 10.0.0.1 key 7 \"old\"\ntacacs-server host 10.0.0.2 key 7 \"old\"\n"
	for name, tc := range map[string]struct {
		platform Platform
		config   string
		ours     Ours
		want     []Server
		commands []string
	}{
		"both the platform's": {NXOS, config, func([]string, string) bool { return true },
			[]Server{{"10.0.0.1", true}, {"10.0.0.2", true}},
			[]string{"tacacs-server host 10.0.0.1 key ******", "tacacs-server host 10.0.0.2 key ******"}},
		"the backup someone else's": {NXOS, config, func(found []string, a string) bool { return slices.Contains(found[:1], a) },
			[]Server{{"10.0.0.1", true}, {"10.0.0.2", false}},
			[]string{"tacacs-server host 10.0.0.1 key ******"}},
	} {
		t.Run(name, func(t *testing.T) {
			d, s := newFake(t, "switch# ")
			steps := []step{
				{"terminal length 0", "\r\nswitch# "},
				{"show running-config | include tacacs-server.host", tc.config + "switch# "},
				{"configure terminal", "\r\nswitch(config)# "},
			}
			for range tc.commands {
				steps = append(steps, step{"*", "\r\nswitch(config)# "})
			}
			steps = append(steps,
				step{"end", "\r\nswitch# "},
				step{"copy running-config startup-config", "\r\n[confirm]"},
				step{"", "Copy complete\r\nswitch# "},
				step{"*", "\r\nswitch# "})
			d.play(t, steps)
			rep, err := changeKey(s, Target{}, tc.platform, tc.ours, "NEW")
			if err != nil || !slices.Equal(rep.Servers, tc.want) || !slices.Equal(rep.Commands, tc.commands) || rep.Entries != len(tc.commands) {
				t.Errorf("report = %+v, err = %v", rep, err)
			}
		})
	}
}
