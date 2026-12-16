// Package session maintains the online session registry from docs/design.md
// section 7.1: TACACS+ and RADIUS sessions appear on accounting Start and
// disappear on Stop, with a TTL that eventually forgets crashed sessions.
package session

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"halocta/internal/cache"
	"halocta/internal/model"
)

// sessionTTL matches the design's "eventually forget" budget; healthy
// Stop records remove entries long before it elapses.
const sessionTTL = 25 * time.Hour

// Entry is one online session.
type Entry struct {
	FramedIP         string                    `json:"framed_ip,omitempty"`
	Endpoint         *model.RadiusEndpointInfo `json:"endpoint,omitempty"`
	Protocol         string                    `json:"protocol"` // tacacs | radius
	ID               string                    `json:"id"`       // unique per protocol
	Username         string                    `json:"username"`
	NAS              string                    `json:"nas,omitempty"`
	Port             string                    `json:"port,omitempty"`
	StartedAt        string                    `json:"started_at"`
	Site             string                    `json:"site,omitempty"`
	Node             string                    `json:"node,omitempty"`
	AccountingID     string                    `json:"acct_session_id,omitempty"`
	DisconnectStatus string                    `json:"disconnect_status,omitempty"`
}

// Registry records online sessions. Implementations never block the
// protocol path: failures are logged and dropped.
type Registry interface {
	Start(ctx context.Context, e Entry)
	Stop(ctx context.Context, protocol, id string)
	List(ctx context.Context) ([]Entry, error)
}

// Noop is the zero registry used when Redis is not configured.
type Noop struct{}

// Start implements Registry.
func (Noop) Start(context.Context, Entry) {}

// Stop implements Registry.
func (Noop) Stop(context.Context, string, string) {}

// List implements Registry.
func (Noop) List(context.Context) ([]Entry, error) { return nil, nil }

const indexKey = "sess:index"

// Redis registry: one index set plus a JSON blob per session (the design's
// sess:tac / sess:rad families behind a common index).
type Redis struct {
	c   *cache.Client
	log *slog.Logger
}

// NewRedis builds the Redis-backed registry.
func NewRedis(c *cache.Client, log *slog.Logger) *Redis {
	if log == nil {
		log = slog.Default()
	}
	return &Redis{c: c, log: log}
}

func member(protocol, id string) string { return protocol + ":" + id }

// Start records a session as online.
func (r *Redis) Start(ctx context.Context, e Entry) {
	if e.StartedAt == "" {
		e.StartedAt = time.Now().UTC().Format(time.RFC3339)
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return
	}
	if err := r.c.IndexAdd(ctx, indexKey, member(e.Protocol, e.ID), string(raw), sessionTTL); err != nil {
		r.log.Warn("session registry start failed", "err", err)
	}
}

// Stop removes a session.
func (r *Redis) Stop(ctx context.Context, protocol, id string) {
	if err := r.c.IndexRemove(ctx, indexKey, member(protocol, id)); err != nil {
		r.log.Warn("session registry stop failed", "err", err)
	}
}

// List returns the currently online sessions, newest entries unordered.
func (r *Redis) List(ctx context.Context) ([]Entry, error) {
	items, err := r.c.IndexList(ctx, indexKey, 5000)
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(items))
	for _, raw := range items {
		var e Entry
		if json.Unmarshal([]byte(raw), &e) == nil {
			out = append(out, e)
		}
	}
	return out, nil
}
