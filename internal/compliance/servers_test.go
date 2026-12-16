package compliance

import (
	"testing"

	"halocta/internal/devmgmt"
	"halocta/internal/model"
)

// TestKnown: what says a server is the platform's, in order — an
// administrator's word, this device's sending, any device's, and a device
// with one server.
func TestKnown(t *testing.T) {
	two := []string{"10.9.9.9", "10.9.9.8"}
	one := []string{"10.9.9.7"}
	for name, tc := range map[string]struct {
		known           Known
		want, wantOther bool // of the first, and of 10.9.9.8
		wantOne         bool
	}{
		"nothing to go by":       {Known{}, false, false, true},
		"this device sent to it": {Known{Seen: map[string]bool{"10.9.9.9": true}}, true, false, true},
		"another device did":     {Known{Platform: map[string]bool{"10.9.9.8": true}}, false, true, true},
		"both":                   {Known{Platform: map[string]bool{"10.9.9.8": true}, Seen: map[string]bool{"10.9.9.9": true}}, true, true, true},
		"marked the platform's":  {Known{Marked: map[string]bool{"10.9.9.9": true}}, true, false, true},
		"marked off":             {Known{Seen: map[string]bool{"10.9.9.9": true}, Platform: map[string]bool{"10.9.9.9": true}, Marked: map[string]bool{"10.9.9.9": false}}, false, false, true},
		"the one, marked off":    {Known{Marked: map[string]bool{"10.9.9.7": false}}, false, false, false},
		"written another way":    {Known{Seen: SentTo([]string{"::ffff:10.9.9.9"})}, true, false, true},
	} {
		ours := tc.known.Ours()
		if got := ours(two, "10.9.9.9"); got != tc.want {
			t.Errorf("%s: first = %v, want %v", name, got, tc.want)
		}
		if got := ours(two, "10.9.9.8"); got != tc.wantOther {
			t.Errorf("%s: second = %v, want %v", name, got, tc.wantOther)
		}
		if got := ours(one, "10.9.9.7"); got != tc.wantOne {
			t.Errorf("%s: one server = %v, want %v", name, got, tc.wantOne)
		}
	}
}

// TestKept: a reading replaces the device's servers with what was found,
// in its order — an administrator's word stands where there is one, and
// an entry the administrator made stays until the device shows it.
func TestKept(t *testing.T) {
	existing := []model.DeviceServer{
		{Address: "10.9.9.9", Ours: true},
		{Address: "10.9.9.8", Ours: false, Marked: true},
		{Address: "10.9.9.7", Ours: true, Marked: true, Entered: true},
		{Address: "10.9.9.6", Ours: true, Marked: true, Entered: true},
	}
	kept := Kept(existing, []devmgmt.Server{{Address: "10.9.9.8", Ours: true}, {Address: "10.9.9.7", Ours: false}, {Address: "10.9.9.5", Ours: false}})
	want := []model.DeviceServer{
		{Address: "10.9.9.8", Ours: false, Marked: true},
		{Address: "10.9.9.7", Ours: true, Marked: true},
		{Address: "10.9.9.5", Ours: false},
		{Address: "10.9.9.6", Ours: true, Marked: true, Entered: true},
	}
	if len(kept) != len(want) {
		t.Fatalf("kept = %+v", kept)
	}
	for i := range want {
		if kept[i] != want[i] {
			t.Errorf("kept[%d] = %+v, want %+v", i, kept[i], want[i])
		}
	}
	if got := Kept(nil, nil); got != nil {
		t.Errorf("nothing read = %+v, want nothing", got)
	}
}

// TestStated: a device form's list speaks for a server only where it
// differs from what was found out, or was already spoken for; a server
// not on record is entered, and stays until the form leaves it out.
func TestStated(t *testing.T) {
	record := []model.DeviceServer{
		{Address: "10.9.9.9", Ours: true},
		{Address: "10.9.9.8", Ours: false, Marked: true},
		{Address: "10.9.9.7", Ours: true, Entered: true},
	}
	// Sent as it stands: nothing is said that was not said already.
	stated := Stated(record, []model.DeviceServer{
		{Address: "10.9.9.9", Ours: true}, {Address: "10.9.9.8", Ours: false}, {Address: "10.9.9.7", Ours: true},
	})
	if len(stated) != 3 || stated[0].Marked || stated[0] != record[0] {
		t.Errorf("as it stands = %+v, want the record left alone", stated)
	}
	// The first said not to be the platform's; the second said anew, the
	// other way; the entered one left where it is; one more entered.
	stated = Stated(record, []model.DeviceServer{
		{Address: "10.9.9.9", Ours: false}, {Address: "10.9.9.8", Ours: true}, {Address: "10.9.9.7", Ours: true}, {Address: "10.9.9.6", Ours: true},
	})
	want := []model.DeviceServer{
		{Address: "10.9.9.9", Ours: false, Marked: true},
		{Address: "10.9.9.8", Ours: true, Marked: true},
		{Address: "10.9.9.7", Ours: true, Marked: true, Entered: true},
		{Address: "10.9.9.6", Ours: true, Marked: true, Entered: true},
	}
	if len(stated) != len(want) {
		t.Fatalf("stated = %+v", stated)
	}
	for i := range want {
		if stated[i] != want[i] {
			t.Errorf("stated[%d] = %+v, want %+v", i, stated[i], want[i])
		}
	}
	// An entered one the form leaves out is gone; one read off the device
	// is not the form's to take away.
	stated = Stated(stated, []model.DeviceServer{{Address: "10.9.9.9", Ours: false}})
	want = []model.DeviceServer{
		{Address: "10.9.9.9", Ours: false, Marked: true},
		{Address: "10.9.9.8", Ours: true, Marked: true},
	}
	if len(stated) != len(want) {
		t.Fatalf("without the entered ones = %+v", stated)
	}
	for i := range want {
		if stated[i] != want[i] {
			t.Errorf("without the entered ones[%d] = %+v, want %+v", i, stated[i], want[i])
		}
	}
	if got := Stated(record, nil); len(got) != 3 {
		t.Errorf("nothing sent = %+v, want the record", got)
	}
}
