package identity

import (
	"testing"
	"time"
)

// TestBreaker: a source that fails three times in a row is skipped for
// half a minute, then let one probe through; a probe that gets through
// closes it again, one that fails keeps it open. One answer in between
// starts the count over.
func TestBreaker(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	b := &breaker{enabled: true, now: func() time.Time { return now }}
	if h := b.health("ad"); h.State != "unknown" {
		t.Errorf("before it was ever asked: %+v, want unknown", h)
	}
	for i := 1; i <= 2; i++ {
		if !b.allow() {
			t.Fatalf("skipped after %d failures; three take it", i)
		}
		b.unreachable()
	}
	if !b.allow() {
		t.Fatal("skipped after two failures; three take it")
	}
	b.unreachable()
	if b.allow() {
		t.Fatal("still asked after three failures in a row")
	}
	if h := b.health("ad"); h.State != "down" || h.Failures != 3 {
		t.Errorf("open: %+v, want down with 3 failures", h)
	}

	// Skipped for the while, then exactly one probe.
	now = now.Add(breakerFor - time.Second)
	if b.allow() {
		t.Fatal("asked before the while is over")
	}
	now = now.Add(time.Second)
	if !b.allow() {
		t.Fatal("no probe once the while is over")
	}
	if b.allow() {
		t.Fatal("a second probe while the first is out")
	}
	if h := b.health("ad"); h.State != "probing" {
		t.Errorf("probing: %+v, want probing", h)
	}

	// A probe that fails opens it again; one that gets through closes it.
	b.unreachable()
	if b.allow() || b.health("ad").State != "down" {
		t.Fatalf("a failed probe did not open it again: %+v", b.health("ad"))
	}
	now = now.Add(breakerFor)
	if !b.allow() {
		t.Fatal("no second probe")
	}
	b.answered()
	if h := b.health("ad"); h.State != "ok" || h.Failures != 0 || !h.LastOK.Equal(now) {
		t.Errorf("closed by a probe that got through: %+v, want ok, no failures, last success now", h)
	}
	if !b.allow() {
		t.Fatal("a closed breaker does not let requests through")
	}

	// An answer in between starts the count over.
	for i := 0; i < 2; i++ {
		b.unreachable()
	}
	b.answered()
	b.unreachable()
	b.unreachable()
	if !b.allow() || b.health("ad").State != "ok" {
		t.Fatalf("two failures since the last answer: %+v, want ok and asked", b.health("ad"))
	}
}

// TestBreakerDisabled: with the breaker off a failing source is still
// asked every time, but its health still says it is down.
func TestBreakerDisabled(t *testing.T) {
	b := &breaker{now: time.Now}
	for i := 0; i < 5; i++ {
		if !b.allow() {
			t.Fatal("a disabled breaker skipped a request")
		}
		b.unreachable()
	}
	if h := b.health("ad"); h.State != "down" || h.Failures != 5 {
		t.Errorf("health = %+v, want down with 5 failures", h)
	}
}
