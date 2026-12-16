package compliance

import (
	"testing"
	"time"

	"halocta/internal/model"
)

var (
	t0     = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	day    = 24 * time.Hour
	policy = Policy{Enabled: true, AutoRotate: true, EveryDays: 90, OverlapDays: 14, RetryHours: 24, Batch: 5}
)

// keyed is a device with a key of its own, set at setAt; managed: the
// platform has an account to log in with.
func keyed(name, ip string, setAt time.Time, managed bool) model.Device {
	d := model.Device{Name: name, IP: ip, TacacsKey: "key-of-" + name, TacacsKeyInfo: &model.KeyInfo{SetAt: setAt}}
	if managed {
		d.Management = &model.DeviceManagement{Profile: "ops"}
	}
	return d
}

// open is a device with a change of key under way since t0 — each call a
// device of its own: the new key set then, the one before kept beside it.
func open(managed bool) model.Device {
	d := keyed("sw", "10.0.0.1", t0, managed)
	d.TacacsKey, d.TacacsKeyInfo = "new-key", &model.KeyInfo{SetAt: t0, Rotation: &model.KeyRotation{Previous: "key-of-sw"}}
	return d
}

// saved: the platform wrote the new key into the device and saved it.
func saved(d model.Device) model.Device {
	d.TacacsKeyInfo.Rotation.SavedAt = t0.Add(time.Hour)
	return d
}

// switched: the device was seen with its new key.
func switched(d model.Device) model.Device {
	d.TacacsKeyInfo.Rotation.SwitchedAt = t0.Add(2 * time.Hour)
	return d
}

// tried: the last try to write the device failed, at at, for reason.
func tried(d model.Device, at time.Time, reason string) model.Device {
	d.TacacsKeyInfo.Rotation.TriedAt, d.TacacsKeyInfo.Rotation.Error = at, reason
	return d
}

// ended is the device once its change is over: the old key gone.
func ended(d model.Device) model.Device {
	d.TacacsKeyInfo.Rotation.Previous = ""
	return d
}

// TestAssess: how a device's key stands, by what is known of it
// (docs/design.md, section 3.3).
func TestAssess(t *testing.T) {
	cases := []struct {
		name string
		d    model.Device
		at   time.Time
		want State
		hand bool          // a person has to change the key on the device
		loud bool          // it is said out loud
		next time.Duration // until the next try
	}{
		{"a device with no key of its own", model.Device{Name: "r", IP: "10.0.0.0/24"}, t0, NoKey, false, false, 0},
		{"a key set before this was kept track of", model.Device{Name: "sw", IP: "10.0.0.1", TacacsKey: "k", TacacsKeyInfo: &model.KeyInfo{}}, t0, Unknown, false, false, 0},
		{"a key ten days old", keyed("sw", "10.0.0.1", t0.Add(-10*day), false), t0, Fresh, false, false, 0},
		{"a key ninety days old to the minute", keyed("sw", "10.0.0.1", t0.Add(-90*day), false), t0, Due, true, true, 0},
		{"a due key the platform can change itself", keyed("sw", "10.0.0.1", t0.Add(-91*day), true), t0, Due, false, true, 0},
		{"a change under way on a device the platform writes", open(true), t0.Add(5 * day), Rotating, false, false, 0},
		{"a change under way on a device a person writes", open(false), t0.Add(5 * day), Rotating, true, false, 0},
		{"…seen with the new key: the person has done it", switched(open(false)), t0.Add(5 * day), Rotating, false, false, 0},
		{"a change past its overlap, the device still on the old key", open(true), t0.Add(15 * day), Overdue, false, true, 0},
		{"…from the very end of the overlap", open(true), t0.Add(14 * day), Overdue, false, true, 0},
		{"…but not a moment before", open(true), t0.Add(14*day - time.Second), Rotating, false, false, 0},
		{"a try that failed", tried(open(true), t0.Add(time.Hour), "login: refused"), t0.Add(2 * time.Hour), Failed, false, true, 23 * time.Hour},
		{"over, the device never took the key, and nobody wrote it", ended(open(false)), t0.Add(30 * day), Stranded, true, true, 0},
		{"over, the device was written but has not sent anything yet", ended(saved(open(true))), t0.Add(30 * day), Fresh, false, false, 0},
		{"over and switched: a key like any other", ended(switched(open(false))), t0.Add(100 * day), Due, true, true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := policy.Assess(tc.at, tc.d)
			if s.State != tc.want || s.Hand != tc.hand || s.Attention != tc.loud {
				t.Errorf("state = %s hand = %v attention = %v; want %s %v %v", s.State, s.Hand, s.Attention, tc.want, tc.hand, tc.loud)
			}
			if tc.next > 0 && !s.NextTry.Equal(tc.at.Add(tc.next)) {
				t.Errorf("next try = %v, want %v", s.NextTry, tc.at.Add(tc.next))
			}
		})
	}
}

// TestMayEnd: the old key is dropped once the device is known to be on
// the new one — seen with it, and it saved there, or the overlap past
// where a person had to save it. Under the expiring policy it is dropped
// at the end of the overlap whether the device moved over or not.
func TestMayEnd(t *testing.T) {
	insisting := policy
	insisting.ExpirePrevious = true
	cases := []struct {
		name string
		d    model.Device
		at   time.Time
		may  bool // ended, the device having been seen with the new key
		must bool // ended by the expiring policy, moved over or not
	}{
		{"just started", open(false), t0, false, false},
		{"seen, not saved, a person's device, the overlap not over", switched(open(false)), t0.Add(3 * day), false, false},
		{"seen, not saved, the overlap over", switched(open(false)), t0.Add(14 * day), true, true},
		{"seen and saved by the platform", switched(saved(open(true))), t0.Add(time.Hour), true, false},
		{"saved but never seen", saved(open(true)), t0.Add(30 * day), false, true},
		{"not moved over, the overlap over", open(true), t0.Add(14 * day), false, true},
	}
	for _, tc := range cases {
		if got := policy.MayEnd(tc.at, policy.Assess(tc.at, tc.d)); got != tc.may {
			t.Errorf("%s: may end = %v, want %v", tc.name, got, tc.may)
		}
		if got := insisting.MustEnd(tc.at, insisting.Assess(tc.at, tc.d)); got != tc.must {
			t.Errorf("%s: must end under the expiring policy = %v, want %v", tc.name, got, tc.must)
		}
		if policy.MustEnd(tc.at, policy.Assess(tc.at, tc.d)) {
			t.Errorf("%s: the default policy forces an end", tc.name)
		}
	}
}

// TestValidate: what is kept as a policy has to be whole numbers in
// range, an overlap shorter than the rotation period, and addresses. What
// is left out is the default.
func TestValidate(t *testing.T) {
	if err := Default().Validate(); err != nil {
		t.Fatalf("the default is not sound: %v", err)
	}
	for name, p := range map[string]Policy{
		"no period at all": {EveryDays: -1},
		"too long":         {EveryDays: 4000},
		"overlap as long":  {EveryDays: 14, OverlapDays: 14},
		"overlap over":     {EveryDays: 30, OverlapDays: 31},
		"retry at once":    {EveryDays: 90, OverlapDays: 14, RetryHours: -1},
		"an endless retry": {EveryDays: 90, OverlapDays: 14, RetryHours: 10000},
		"no batch":         {EveryDays: 90, OverlapDays: 14, Batch: -1},
		"a huge batch":     {EveryDays: 90, OverlapDays: 14, Batch: 1000},
	} {
		if err := p.Validate(); err == nil {
			t.Errorf("%s: accepted %+v", name, p)
		}
	}
}

// TestOwnAddress: a device entered as an address, or as a prefix of one
// address, has that address; a range has none.
func TestOwnAddress(t *testing.T) {
	for ip, want := range map[string]string{
		"10.0.0.1":        "10.0.0.1",
		"10.0.0.1/32":     "10.0.0.1",
		"2001:db8::1":     "2001:db8::1",
		"2001:db8::1/128": "2001:db8::1",
		"10.0.0.0/24":     "",
		"10.0.0.1/31":     "",
		"::ffff:10.0.0.1": "10.0.0.1",
	} {
		if got := OwnAddress(ip); got != want {
			t.Errorf("OwnAddress(%q) = %q, want %q", ip, got, want)
		}
	}
	d := keyed("sw", "10.0.0.1/32", t0, true)
	if Managed(d) && Address(d) != "10.0.0.1" {
		t.Errorf("a device entered as /32 is reached at %q", Address(d))
	}
	d.Management = &model.DeviceManagement{Profile: "ops", Address: "10.9.9.9"}
	if Address(d) != "10.9.9.9" {
		t.Errorf("the management address comes first: %q", Address(d))
	}
}

// TestNewKey: a key is long, made only of letters, digits, "-" and "_"
// — nothing a device's command line gives a meaning — with all four kinds
// in it, and never twice the same.
func TestNewKey(t *testing.T) {
	seen := map[string]bool{}
	for range 500 {
		k := NewKey()
		if len(k) != 24 {
			t.Fatalf("key %q has %d characters, want 24", k, len(k))
		}
		var upper, lower, digit, mark int
		for _, c := range k {
			switch {
			case c >= 'A' && c <= 'Z' && c != 'O' && c != 'I':
				upper++
			case c >= 'a' && c <= 'z' && c != 'l':
				lower++
			case c >= '2' && c <= '9':
				digit++
			case c == '-' || c == '_':
				mark++
			default:
				t.Fatalf("key %q has %q in it", k, c)
			}
		}
		if upper < 2 || lower < 2 || digit < 2 || mark < 2 {
			t.Fatalf("key %q has %d capitals, %d small letters, %d digits, %d marks", k, upper, lower, digit, mark)
		}
		if seen[k] {
			t.Fatalf("key %q came twice", k)
		}
		seen[k] = true
	}
}
