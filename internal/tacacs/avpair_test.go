package tacacs

import "testing"

func TestParseAVPairs(t *testing.T) {
	pairs := ParseAVPairs([]string{"service=shell", "cmd=show", "malformed", "=novalue", "cmdarg-1=x"})
	want := []AVPair{
		{Name: "service", Value: "shell"},
		{Name: "cmd", Value: "show"},
		{Name: "cmdarg-1", Value: "x"},
	}
	if len(pairs) != len(want) {
		t.Fatalf("got %d pairs, want %d: %+v", len(pairs), len(want), pairs)
	}
	for i := range want {
		if pairs[i] != want[i] {
			t.Errorf("pair %d = %+v, want %+v", i, pairs[i], want[i])
		}
	}
	if v, ok := Get(pairs, "cmd"); !ok || v != "show" {
		t.Errorf(`Get("cmd") = %q, %v; want "show", true`, v, ok)
	}
	if _, ok := Get(pairs, "missing"); ok {
		t.Error("Get(missing) reported present")
	}
}

func TestAVPairString(t *testing.T) {
	p := AVPair{Name: "priv-lvl", Value: "15"}
	if p.String() != "priv-lvl=15" {
		t.Fatalf("String() = %q", p.String())
	}
	if back, ok := ParseAVPair(p.String()); !ok || back != p {
		t.Fatalf("reparse mismatch: %+v", back)
	}
}
