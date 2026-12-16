package identity

import (
	"context"
	"net"
	"testing"
	"time"

	"halocta/internal/model"
)

// TestBreakerSkipsWithoutPunishing: once the breaker is open a request is
// answered Unreachable at once, and that is not held against the source —
// the window is not pushed out by asking. When it is over, a request gets
// through to the source again.
//
// A source that never answers stands in for a dead directory: the test
// opens a port and holds every connection without a word.
func TestBreakerSkipsWithoutPunishing(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // held open, never answered
		}
	}()
	now := time.Now()
	l := NewLDAP(model.IdentitySource{Name: "ad", Type: "ad", URL: "ldap://" + ln.Addr().String(), BaseDN: "dc=x"})
	l.EnableBreaker()
	l.servers[0].breaker.now = func() time.Time { return now }

	// Each try may take a moment: that is a request reaching the source.
	try := func() (outcome Outcome, took time.Duration) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		began := time.Now()
		_, outcome = l.Check(ctx, "alice", "pw")
		return outcome, time.Since(began)
	}
	for i := 0; i < breakerThreshold; i++ {
		if outcome, _ := try(); outcome != Unreachable {
			t.Fatalf("try %d = %v, want unreachable", i+1, outcome)
		}
	}
	if h := l.Health()[0]; h.State != "down" {
		t.Fatalf("after %d failures = %+v, want down", breakerThreshold, h)
	}
	opened := now

	// Open: asking is answered at once, and does not move the window —
	// logins keep coming while the source is down, a few seconds apart.
	for i := 0; i < 5; i++ {
		if outcome, took := try(); outcome != Unreachable || took > 100*time.Millisecond {
			t.Fatalf("while open, try %d = %v in %v: it reached the source", i+1, outcome, took)
		}
		now = now.Add(5 * time.Second)
	}
	now = opened.Add(breakerFor - time.Second)
	if outcome, took := try(); outcome != Unreachable || took > 100*time.Millisecond {
		t.Fatalf("a second before the window is over = %v in %v, want skipped", outcome, took)
	}

	// Over: one request is let through — and reaches the source.
	now = opened.Add(breakerFor + time.Second)
	if outcome, took := try(); outcome != Unreachable || took < 200*time.Millisecond {
		t.Fatalf("after the window = %v in %v, want a request that reached the source and timed out", outcome, took)
	}
	// It failed, so the source is still down, and skipped again.
	if outcome, took := try(); outcome != Unreachable || took > 100*time.Millisecond {
		t.Fatalf("after a failed probe = %v in %v, want skipped", outcome, took)
	}
}
