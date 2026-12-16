package devmgmt

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// step is one line the platform types, and what the device says to it.
// typed "*" stands for any line: a probe's password is made up as it goes.
type step struct{ typed, says string }

// play has the device answer the platform in this order, and nothing
// else: a line typed out of turn is a surprise.
func (d *fakeDevice) play(t *testing.T, steps []step) {
	t.Helper()
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for i := 0; ; i++ {
			var line string
			select {
			case line = <-d.typed:
			case <-stop:
				return
			}
			if i >= len(steps) {
				t.Errorf("the platform typed %q; nothing more was to be typed (%d steps in all)", line, len(steps))
				return
			}
			if line != steps[i].typed && steps[i].typed != "*" {
				t.Errorf("the platform typed %q; step %d was to be %q", line, i+1, steps[i].typed)
				return
			}
			d.say(steps[i].says)
		}
	}()
}

const servers = "198.51.100.7"

// The exchanges below are what the four platforms said when a key was
// really changed on them.

func TestChangeOnIOS(t *testing.T) {
	d, s := newFake(t, "Switch#")
	d.play(t, []step{
		{"terminal length 0", "\r\nSwitch#"},
		{"show running-config | include ^tacacs|^ address|^ port|^ timeout|^ key|^ single-connection",
			"tacacs server halocta\n address ipv4 " + servers + "\n key old-key\n timeout 5\r\nSwitch#"},
		{"configure terminal", "Enter configuration commands, one per line. End with CNTL/Z.\r\nSwitch(config)#"},
		{"tacacs server halocta", "\r\nSwitch(config-tacacs)#"},
		{"key NEW", "\r\nSwitch(config-tacacs)#"},
		{"end", "\r\nSwitch#"},
		{"write memory", "Building configuration...\r\n[OK]\r\nSwitch#"},
		{"*", "test aaa group tacacs+ hc-probe ***** legacy\r\nAuthentication Failed\r\nSwitch#"},
	})
	rep, err := changeKey(s, Target{}, IOS, nil, "NEW")
	if err != nil || !rep.Saved || !rep.Probed || rep.Committed || rep.Entries != 1 ||
		!slices.Equal(rep.Commands, []string{"tacacs server halocta", "key ******"}) || rep.Platform != IOS {
		t.Errorf("report = %+v, err = %v", rep, err)
	}
}

func TestChangeOnNXOS(t *testing.T) {
	d, s := newFake(t, "switch#")
	d.play(t, []step{
		{"terminal length 0", "\r\nswitch# "},
		{"show running-config | include tacacs-server.host", "tacacs-server host " + servers + " key 7 \"old-key\"\r\nswitch# "},
		{"configure terminal", "Enter configuration commands, one per line.  End with CNTL/Z.\r\nswitch(config)# "},
		{"tacacs-server host " + servers + " key NEW", "\r\nswitch(config)# "},
		{"end", "\r\nswitch# "},
		{"copy running-config startup-config", "\r\n[confirm]"},
		{"", "Copy complete\r\nswitch# "},
		{"*", "Authentication Failed\r\nswitch# "},
	})
	rep, err := changeKey(s, Target{}, NXOS, nil, "NEW")
	if err != nil || !rep.Saved || !rep.Probed || rep.Committed || rep.Entries != 1 {
		t.Errorf("report = %+v, err = %v", rep, err)
	}
}

func TestChangeOnASA(t *testing.T) {
	d, s := newFake(t, "ciscoasa# ")
	d.play(t, []step{
		{"terminal pager 0", "\r\n\rciscoasa# "},
		// Refused by command authorization once, on a real device.
		{"terminal width 200", "ERROR: % Invalid input detected at '^' marker.\r\n\r\nciscoasa# "},
		{"show running-config | include ^aaa-server", "aaa-server HALOCTA protocol tacacs+\naaa-server HALOCTA (inside) host " + servers + "\r\nciscoasa# "},
		{"configure terminal", "\r\nciscoasa(config)# "},
		{"aaa-server HALOCTA (inside) host " + servers, "\r\nciscoasa(config-aaa-server-host)# "},
		{"key NEW", "Confirm the key:"},
		{"NEW", "\r\nciscoasa(config-aaa-server-host)# "},
		{"end", "\r\nciscoasa# "},
		{"write memory", "Building configuration...\r\nCryptochecksum: 0000\r\n[OK]\r\n\nciscoasa# "},
		// No probe: its line would be past what the device takes, its
		// line being narrow.
	})
	rep, err := changeKey(s, Target{}, ASA, nil, "NEW")
	if err != nil || !rep.Saved || rep.Probed || rep.Committed || rep.Entries != 1 {
		t.Errorf("report = %+v, err = %v", rep, err)
	}
}

// TestChangeOnHuawei: written, committed where it was made — and only then
// in effect —, and saved, with the device's questions answered.
func TestChangeOnHuawei(t *testing.T) {
	const read = "hwtacacs enable\nhwtacacs server template halocta\n hwtacacs server authentication " + servers +
		"\n hwtacacs server shared-key cipher %^%#old%^%#\n"
	save := []step{
		{"save", "Warning: The current configuration will be written to the device. Continue? [Y/N]:"},
		{"Y", "It will take several minutes to save configuration file, please wait.......\r\nConfiguration file had been saved successfully\r\n<HUAWEI>"},
	}
	for name, steps := range map[string][]step{
		"committed in the view": {
			{"screen-length 0 temporary", "Info: The configuration takes effect on the current user terminal interface only.\r\n<HUAWEI>"},
			{"display current-configuration | include hwtacacs", read + "<HUAWEI>"},
			{"system-view", "Enter system view, return user view with return command.\r\n[~HUAWEI]"},
			{"hwtacacs server template halocta", "\r\n[~HUAWEI-hwtacacs-halocta]"},
			{"hwtacacs server shared-key cipher NEW", "Warning: The shared-key string is weak.\r\n[*HUAWEI-hwtacacs-halocta]"},
			{"commit", "Info: Current configuration save to the slot successfully.\r\n[~HUAWEI-hwtacacs-halocta]"},
			{"return", "\r\n<HUAWEI>"},
		},
		// A device that does not take the commit there asks on the way
		// out, in its own words.
		"committed on the way out": {
			{"screen-length 0 temporary", "\r\n<HUAWEI>"},
			{"display current-configuration | include hwtacacs", read + "<HUAWEI>"},
			{"system-view", "\r\n[~HUAWEI]"},
			{"hwtacacs server template halocta", "\r\n[~HUAWEI-hwtacacs-halocta]"},
			{"hwtacacs server shared-key cipher NEW", "\r\n[*HUAWEI-hwtacacs-halocta]"},
			{"commit", "Error: Unrecognized command found at '^' position.\r\n[*HUAWEI-hwtacacs-halocta]"},
			{"return", "Warning: Uncommitted configurations found. Are you sure to commit them before exiting? [Y(yes)/N(no)/C(cancel)]:"},
			{"Y", "Info: This operation may take a few seconds.\r\n<HUAWEI>"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, s := newFake(t, "<HUAWEI>")
			d.play(t, append(steps, save...))
			rep, err := changeKey(s, Target{}, Huawei, nil, "NEW")
			if err != nil || !rep.Saved || !rep.Committed || rep.Probed || rep.Entries != 1 ||
				!slices.Equal(rep.Commands, []string{"system-view", "hwtacacs server template halocta", "hwtacacs server shared-key cipher ******"}) {
				t.Errorf("report = %+v, err = %v", rep, err)
			}
		})
	}
}

// TestChangeStopsAtTheFirstRefusal: nothing is saved, and the error says
// which command, with what the device said — and never the key.
func TestChangeStopsAtTheFirstRefusal(t *testing.T) {
	d, s := newFake(t, "Switch#")
	d.play(t, []step{
		{"terminal length 0", "\r\nSwitch#"},
		{"show running-config | include ^tacacs|^ address|^ port|^ timeout|^ key|^ single-connection",
			"tacacs server halocta\n address ipv4 " + servers + "\r\nSwitch#"},
		{"configure terminal", "\r\nSwitch(config)#"},
		{"tacacs server halocta", "\r\nSwitch(config-tacacs)#"},
		{"key NEW", "% Authorization failed.\r\nSwitch(config-tacacs)#"},
		{"end", "\r\nSwitch#"},
		// Nothing else: not saved.
	})
	_, err := changeKey(s, Target{}, IOS, nil, "NEW")
	var r refusal
	if !errors.As(err, &r) || r.cmd != "key ******" || !strings.Contains(r.said, "Authorization failed") {
		t.Errorf("err = %v", err)
	}
}

// TestChangeNotSaved: in effect, but not saved — said as what it is, for
// it would be the old key again after a restart.
func TestChangeNotSaved(t *testing.T) {
	d, s := newFake(t, "Switch#")
	d.play(t, []step{
		{"terminal length 0", "\r\nSwitch#"},
		{"show running-config | include ^tacacs|^ address|^ port|^ timeout|^ key|^ single-connection",
			"tacacs server halocta\n address ipv4 " + servers + "\r\nSwitch#"},
		{"configure terminal", "\r\nSwitch(config)#"},
		{"tacacs server halocta", "\r\nSwitch(config-tacacs)#"},
		{"key NEW", "\r\nSwitch(config-tacacs)#"},
		{"end", "\r\nSwitch#"},
		{"write memory", "% Authorization failed.\r\nSwitch#"},
	})
	rep, err := changeKey(s, Target{}, IOS, nil, "NEW")
	if !errors.Is(err, ErrNotSaved) || rep.Saved || !strings.Contains(rep.Said, "Authorization failed") {
		t.Errorf("report = %+v, err = %v", rep, err)
	}
}

// TestChangeLeavesOthersPendingChangesAlone: a device with changes waiting
// that are not this one's is left as it is — nothing written, nobody's
// work committed.
func TestChangeLeavesOthersPendingChangesAlone(t *testing.T) {
	d, s := newFake(t, "<HUAWEI>")
	d.play(t, []step{
		{"screen-length 0 temporary", "\r\n<HUAWEI>"},
		{"display current-configuration | include hwtacacs",
			"hwtacacs server template halocta\n hwtacacs server authentication " + servers + "\n hwtacacs server shared-key cipher %^%#old%^%#\n<HUAWEI>"},
		{"system-view", "\r\n[*HUAWEI]"},
		{"return", "Warning: Uncommitted configurations found. Are you sure to commit them before exiting? [Y(yes)/N(no)/C(cancel)]:"},
		{"N", "\r\n<HUAWEI>"},
	})
	_, err := changeKey(s, Target{}, Huawei, nil, "NEW")
	if !errors.Is(err, ErrUncommitted) {
		t.Errorf("err = %v, want ErrUncommitted", err)
	}
}

// TestChangeFindsThePlatformItself: told nothing, it asks — and then
// goes about it in that platform's way. A platform there is no way with is
// refused before anything is typed.
func TestChangeFindsThePlatformItself(t *testing.T) {
	d, s := newFake(t, "ciscoasa# ")
	d.play(t, []step{
		{"show version", "Cisco Adaptive Security Appliance Software Version 9.1(5)16\r\nciscoasa# "},
		{"terminal pager 0", "\r\n\rciscoasa# "},
		{"terminal width 200", "ERROR: % Invalid input detected at '^' marker.\r\n\rciscoasa# "},
		{"show running-config | include ^aaa-server", "ERROR: % Authorization failed\r\nciscoasa# "},
	})
	rep, err := changeKey(s, Target{}, "", nil, "NEW")
	if !errors.Is(err, ErrRejected) || rep.Platform != ASA {
		t.Errorf("report = %+v, err = %v", rep, err)
	}
	if _, err := changeKey(s, Target{}, Platform("junos"), nil, "NEW"); err == nil {
		t.Error("a platform there is no way with was accepted")
	}
}
