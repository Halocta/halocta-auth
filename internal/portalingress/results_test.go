package portalingress

import (
	"testing"
	"time"
)

func TestReturnWindowAndReauthentication(t *testing.T) {
	start := time.Date(2026, 1, 2, 21, 0, 0, 0, time.UTC)
	a := &loginAttempt{issued: start.Add(-time.Minute), returned: start, ip: "192.0.2.3", mac: "02:01:02:03:04:05"}
	first := networkEvent{At: start, StartedAt: start, Status: "success", Timeout: 300, IP: a.ip, MAC: a.mac, Account: "g***1"}
	newer := first
	newer.At, newer.StartedAt, newer.Account = start.Add(12*time.Second), start.Add(12*time.Second), "g***2"
	check := func(t *testing.T, delta time.Duration, events []networkEvent, status string, refresh bool, seconds int) {
		t.Helper()
		result := a.resolve(events, start.Add(delta))
		if result.Status != status || result.Refresh != refresh || result.RemainingSeconds != seconds {
			t.Fatalf("at %s: %+v", delta, result)
		}
		if status == "success" && result.Account != "g***1" || status != "success" && result.Account != "" {
			t.Fatal("result disclosed an unrelated account")
		}
	}
	check(t, 0, nil, "pending", true, 0)
	check(t, 29*time.Second, nil, "pending", true, 0)
	check(t, 30*time.Second, nil, "unavailable", false, 0)
	late := newer
	late.At = start.Add(time.Minute)
	late.StartedAt = late.At
	check(t, time.Minute, []networkEvent{late}, "unavailable", false, 0)
	// A delayed delivery of an in-window authorization can still be verified.
	check(t, time.Minute, []networkEvent{first}, "success", true, 240)
	check(t, 2*time.Minute, []networkEvent{newer, first}, "success", true, 180)
	check(t, 2*time.Minute, []networkEvent{newer}, "unavailable", false, 0)
	check(t, 5*time.Minute-time.Millisecond, []networkEvent{first}, "success", true, 1)
	check(t, 5*time.Minute, []networkEvent{first}, "expired", false, 0)
}

func TestResultProviderIsScopedToOneGateway(t *testing.T) {
	c := Controller{ID: "east", Vendor: "fortinet", Origin: "https://east.example:1003", ResultSocket: "/run/east.sock"}
	if _, err := newControllerResults([]Controller{c}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"./relative", "/", "/run/a/../east.sock", "/run/east.sock/"} {
		test := c
		test.ResultSocket = bad
		if _, err := newControllerResults([]Controller{test}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	d := c
	d.ID = "west"
	if _, err := newControllerResults([]Controller{c, d}); err == nil {
		t.Error("shared provider across gateways")
	}
	d.Vendor = "aruba"
	if _, err := newControllerResults([]Controller{d}); err == nil {
		t.Error("accepted unsupported redirect format")
	}
}

func TestLatestDecisionCannotFallBackToOlderSuccess(t *testing.T) {
	start := time.Now()
	a := loginAttempt{ip: "192.0.2.3", mac: "02:01:02:03:04:05", issued: start, returned: start.Add(2 * time.Second)}
	ok := networkEvent{At: start, StartedAt: start, Status: "success", IP: a.ip, MAC: a.mac}
	bad := networkEvent{At: start.Add(time.Second), Status: "failed", MAC: a.mac}
	for _, events := range [][]networkEvent{{ok, bad}, {bad, ok}} {
		a.matched = time.Time{}
		if result := a.resolve(events, a.returned); result.Status != "failed" {
			t.Fatal(result)
		}
	}
}

func TestReturnWithConcurrentDecisions(t *testing.T) {
	now := time.Now()
	a := loginAttempt{ip: "192.0.2.3", mac: "02:01:02:03:04:05", issued: now.Add(-time.Second), returned: now}
	ok := networkEvent{At: now, StartedAt: now, Status: "success", IP: a.ip, MAC: a.mac, Account: "a***z"}
	denied := networkEvent{At: now, Status: "failed", MAC: a.mac}
	other := ok
	other.Account = "b***y"
	for _, events := range [][]networkEvent{{ok, denied}, {denied, ok}, {other, ok}, {ok, other}} {
		if r := a.resolve(events, now); r.Status != "pending" || r.Account != "" || !a.matched.IsZero() {
			t.Errorf("conflicting evidence cannot identify this login: %+v", r)
		}
	}
	if r := a.resolve([]networkEvent{ok, other}, now.Add(confirmWindow)); r.Status != "unavailable" || r.Refresh {
		t.Fatalf("conflicting evidence should stop retrying: %+v", r)
	}
}
