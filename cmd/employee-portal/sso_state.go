package main

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Values are immutable. After validating a read, a caller must win consume
// before issuing a credential. A shared-store failure never falls back to RAM.
type authState struct {
	pool    *pgxpool.Pool
	mu      sync.Mutex
	buckets map[string]map[[32]byte]stateEntry
}
type stateEntry struct {
	value  json.RawMessage
	expiry time.Time
}

var errStateBusy = errors.New("SSO state unavailable or duplicate")

func (s *authState) put(ctx context.Context, kind string, key [32]byte, value any, until time.Time) error {
	raw, e := json.Marshal(value)
	if e != nil {
		return e
	}
	if s.pool != nil {
		var ok bool
		e = s.pool.QueryRow(ctx, "SELECT public.sso_state_put($1,$2,$3,$4)", kind, key[:], raw, until).Scan(&ok)
		if e == nil && !ok {
			return errStateBusy
		}
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.buckets == nil {
		s.buckets = make(map[string]map[[32]byte]stateEntry)
	}
	b := s.buckets[kind]
	if b == nil {
		b = make(map[[32]byte]stateEntry)
		s.buckets[kind] = b
	}
	now := time.Now()
	for k, v := range b {
		if !v.expiry.After(now) {
			delete(b, k)
		}
	}
	if _, exists := b[key]; exists || len(b) >= 8192 {
		return errStateBusy
	}
	b[key] = stateEntry{raw, until}
	return nil
}
func (s *authState) get(ctx context.Context, kind string, key [32]byte, dst any) bool {
	var raw []byte
	if s.pool != nil {
		if e := s.pool.QueryRow(ctx, "SELECT value FROM public.sso_auth_state WHERE kind=$1 AND key=$2 AND expires_at>now()", kind, key[:]).Scan(&raw); e != nil {
			return false
		}
	} else {
		s.mu.Lock()
		entry, ok := s.buckets[kind][key]
		s.mu.Unlock()
		if !ok || !entry.expiry.After(time.Now()) {
			return false
		}
		raw = entry.value
	}
	return json.Unmarshal(raw, dst) == nil
}
func (s *authState) consume(ctx context.Context, kind string, key [32]byte) (bool, error) {
	if s.pool != nil {
		var ok bool
		e := s.pool.QueryRow(ctx, "DELETE FROM public.sso_auth_state WHERE kind=$1 AND key=$2 AND expires_at>now() RETURNING true", kind, key[:]).Scan(&ok)
		if errors.Is(e, pgx.ErrNoRows) {
			return false, nil
		}
		return ok, e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.buckets[kind][key]
	delete(s.buckets[kind], key)
	return ok && entry.expiry.After(time.Now()), nil
}
