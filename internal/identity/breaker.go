package identity

import (
	"sync"
	"time"
)

// A circuit breaker for one source (docs/design-distributed.md, section
// 6.3). A source that keeps being unreachable is skipped for a while, so
// it costs no time on a login — a device gives an authentication a few
// seconds, and a dead primary must not eat them — and is probed once that
// while is over: the probe that succeeds closes it again, which is the
// automatic switch-back to the primary.

// How many answers in a row a source must fail to be skipped, for how
// long, and what its health is called.
const (
	breakerThreshold = 3
	breakerFor       = 30 * time.Second
)

// Health is how a source is doing, as the node reports it.
type Health struct {
	Name     string    `json:"name"`
	Server   string    `json:"server,omitempty"` // which of the source's servers
	State    string    `json:"state"`            // ok | down | probing | unknown
	Failures int       `json:"consecutive_failures"`
	LastOK   time.Time `json:"last_success,omitzero"`
}

type breaker struct {
	mu        sync.Mutex
	enabled   bool
	failures  int
	openUntil time.Time
	probing   bool
	lastOK    time.Time
	now       func() time.Time
}

// enable has the breaker skip a failing source; disabled, it only watches.
func (b *breaker) enable() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.enabled = true
}

// allow reports whether a request to the source may go out now, and — if
// the breaker is open and its while is over — lets this one be the probe.
func (b *breaker) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.enabled || b.failures < breakerThreshold {
		return true
	}
	now := b.now()
	if now.Before(b.openUntil) || b.probing {
		return false
	}
	b.probing = true // one probe at a time
	return true
}

// answered is called when the source answered, whatever it said: it is
// reachable.
func (b *breaker) answered() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures, b.probing, b.lastOK = 0, false, b.now()
}

// unreachable is called when it did not.
func (b *breaker) unreachable() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	if b.probing || b.failures >= breakerThreshold {
		b.openUntil, b.probing = b.now().Add(breakerFor), false
	}
}

// health is how the source is doing.
func (b *breaker) health(name string) Health {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := Health{Name: name, State: "ok", Failures: b.failures, LastOK: b.lastOK}
	switch {
	case b.lastOK.IsZero() && b.failures == 0:
		h.State = "unknown" // not asked yet
	case b.probing:
		h.State = "probing"
	case b.failures >= breakerThreshold:
		h.State = "down" // until a probe gets through
	}
	return h
}
