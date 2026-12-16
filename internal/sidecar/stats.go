package sidecar

import (
	"sync/atomic"
	"time"

	"halocta/internal/identity"
)

// Service is what the sidecar is to the node agent and the management
// node: one of a node's protocol services, beside tacacsd.
const Service = "radius"

// Stats counts what the sidecar answered. The node agent reads the counters
// from the diagnostics endpoint and relays them to the management node.
type Stats struct {
	StartedAt time.Time // when this process began to serve

	AuthTotal     atomic.Int64 // authentication requests answered
	AuthAccept    atomic.Int64 // ... with a login allowed
	AuthReject    atomic.Int64 // ... with one refused
	AuthChallenge atomic.Int64 // ... asking for a second factor
	AcctTotal     atomic.Int64 // accounting records taken
}

// NewStats returns the counters of a sidecar that starts serving now.
func NewStats() *Stats { return &Stats{StartedAt: time.Now()} }

// Snapshot is a point-in-time copy for the diagnostics endpoint: the
// service and the node — how the node agent tells its own service's answer
// from another daemon's on the same port — when it started, the counters,
// the configuration it runs, and how each identity source is doing.
func (s *Stats) Snapshot(node string, version int64, sources []identity.Health) map[string]any {
	out := map[string]any{
		"service":        Service,
		"node":           node,
		"started_at":     s.StartedAt.UTC().Format(time.RFC3339),
		"config_version": version,
		"mfa_version":    version,
		"auth_total":     s.AuthTotal.Load(),
		"auth_accept":    s.AuthAccept.Load(),
		"auth_reject":    s.AuthReject.Load(),
		"auth_challenge": s.AuthChallenge.Load(),
		"acct_total":     s.AcctTotal.Load(),
	}
	if len(sources) > 0 {
		out["identity_sources"] = sources
	}
	return out
}
