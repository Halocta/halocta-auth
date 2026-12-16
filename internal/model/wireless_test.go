package model

import "testing"

func TestControllerScopedAPRegistration(t *testing.T) {
	aps := []AccessPoint{
		{Name: "east", Controller: "WLC1", Site: "East", ReportedName: "ap1", BSSIDs: []string{"0011.2233.4455", "0011.2233.4466"}},
		{Name: "west", Controller: "WLC1", Site: "West", ReportedName: "ap2", BSSIDs: []string{"0011.2233.4477"}},
		{Name: "remote", Controller: "WLC2", Site: "Remote", ReportedName: "ap1", BSSIDs: []string{"0011.2233.4455"}},
	}
	index, err := NewAPIndex(aps)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ controller, name, radio, want string }{
		{"WLC1", "ap1", "", "east"}, {"WLC1", "", "00-11-22-33-44-66", "east"}, {"WLC2", "ap1", "001122334455", "remote"},
		{"WLC1", "ap2", "00:11:22:33:44:55", ""}, {"WLC3", "ap1", "001122334455", ""}, {"WLC1", "", "", ""},
	} {
		if got := index.Resolve(tc.controller, tc.name, tc.radio).Name; got != tc.want {
			t.Errorf("%v: got %q", tc, got)
		}
	}
	for _, a := range []AccessPoint{
		{Name: "bad", Controller: "WLC1", Site: "East", ReportedName: "ap1"},
		{Name: "bad", Controller: "WLC1", Site: "East", BSSIDs: []string{"00-11-22-33-44-55"}},
		{Name: "bad", Controller: "WLC1", Site: "East", BSSIDs: []string{"xx"}},
	} {
		if _, err := NewAPIndex(append(aps, a)); err == nil {
			t.Errorf("accepted conflicting or invalid AP %#v", a)
		}
	}
}
