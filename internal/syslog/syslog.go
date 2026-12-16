// Package syslog forwards platform events to external syslog collectors
// (RFC 5424 over UDP or TCP). Forwarding is strictly best-effort: the
// authentication path never blocks or fails because a collector is down.
package syslog

import (
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Severity levels per RFC 5424 (lower = more severe).
var severityRank = map[string]int{
	"emerg": 0, "alert": 1, "crit": 2, "err": 3,
	"warning": 4, "notice": 5, "info": 6, "debug": 7,
}

// Target is one external collector.
type Target struct {
	Name      string
	Host      string
	Port      int
	Transport string // udp | tcp
	Severity  string // minimum severity to forward
	Enabled   bool
}

// Forwarder fans messages out to the configured targets. The zero value
// is ready and drops messages until targets arrive.
type Forwarder struct {
	mu      sync.RWMutex
	targets []Target
}

// Update replaces the target set atomically.
func (f *Forwarder) Update(ts []Target) {
	f.mu.Lock()
	f.targets = ts
	f.mu.Unlock()
}

// Forward sends one message to every enabled target whose severity filter
// admits it. Errors are swallowed by design (collectors are optional).
func (f *Forwarder) Forward(severity, app, msg string) {
	f.mu.RLock()
	targets := f.targets
	f.mu.RUnlock()

	rank, ok := severityRank[strings.ToLower(severity)]
	if !ok {
		rank = severityRank["info"]
	}
	for _, t := range targets {
		if !t.Enabled {
			continue
		}
		min, ok := severityRank[strings.ToLower(t.Severity)]
		if !ok {
			min = severityRank["info"]
		}
		// Forward only messages at least as severe as the filter:
		// a "warning" target must not receive "info" chatter.
		if rank > min {
			continue
		}
		go f.send(t, severity, app, msg)
	}
}

// send formats one RFC 5424 line and ships it. Facility 4 (security/auth)
// is used for everything this platform emits.
func (f *Forwarder) send(t Target, severity, app, msg string) {
	pri := 4*8 + severityRank[strings.ToLower(severity)]
	line := fmt.Sprintf("<%d>1 %s %s %s - - - %s",
		pri, time.Now().UTC().Format(time.RFC3339), hostname(), app, msg)
	addr := net.JoinHostPort(t.Host, fmt.Sprint(t.Port))
	proto := strings.ToLower(t.Transport)
	if proto != "tcp" {
		proto = "udp"
	}
	conn, err := net.DialTimeout(proto, addr, 2*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write([]byte(line))
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil || h == "" {
		return "halocta"
	}
	return h
}
