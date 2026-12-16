package main

import "testing"

// TestSameGaps: the forward loop reports at once when the set of kinds held
// back changes, and only then.
func TestSameGaps(t *testing.T) {
	a := map[string]gap{"authz": {Acked: 40, Next: 61}}
	same := map[string]gap{"authz": {Acked: 40, Next: 61}}
	if !sameGaps(a, same) || !sameGaps(nil, map[string]gap{}) {
		t.Errorf("equal gaps read as different")
	}
	for _, b := range []map[string]gap{
		nil,                              // the gap cleared
		{"authz": {Acked: 40, Next: 71}}, // the node's oldest event changed
		{"authz": {Acked: 40, Next: 61}, "acct": {Acked: 1, Next: 9}}, // another kind is held too
	} {
		if sameGaps(a, b) {
			t.Errorf("gaps %v and %v read as the same", a, b)
		}
	}
}
