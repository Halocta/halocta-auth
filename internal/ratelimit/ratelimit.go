// Package ratelimit implements the login rate limiting and account lockout
// from docs/design.md section 7.1: a sliding-ish window counter plus a
// lock with TTL. The Redis implementation embeds an in-memory fallback and
// degrades to it on Redis errors or an open breaker — authentication
// availability beats precise counting.
package ratelimit

import (
	"context"
	"sync"
	"time"

	"halocta/internal/cache"
)

// Config bounds failed login attempts per principal.
type Config struct {
	Window      time.Duration // counting window
	MaxFailures int           // failures before lockout
	LockTTL     time.Duration // lock duration
}

// Default matches docs/design.md section 8.2: 5 failures lock 15 minutes.
var Default = Config{Window: 5 * time.Minute, MaxFailures: 5, LockTTL: 15 * time.Minute}

// Limiter gates authentication attempts. Implementations must be safe for
// concurrent use and must never block: degrade, don't stall.
type Limiter interface {
	Locked(ctx context.Context, key string) bool
	RecordFailure(ctx context.Context, key string)
	Unlock(ctx context.Context, key string)
}

// --- in-memory implementation (also the degraded fallback) ---

type memEntry struct {
	failures   int
	windowEnd  time.Time
	lockedTill time.Time
}

type Memory struct {
	cfg       Config
	mu        sync.Mutex
	m         map[string]*memEntry
	now       func() time.Time
	nextSweep time.Time
}

// NewMemory builds the in-process limiter.
func NewMemory(cfg Config) *Memory {
	if cfg.MaxFailures <= 0 {
		cfg = Default
	}
	return &Memory{cfg: cfg, m: map[string]*memEntry{}, now: time.Now}
}

func (l *Memory) Locked(_ context.Context, key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[key]
	return ok && l.now().Before(e.lockedTill)
}

func (l *Memory) RecordFailure(_ context.Context, key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !now.Before(l.nextSweep) {
		for k, entry := range l.m {
			if !now.Before(entry.windowEnd) && !now.Before(entry.lockedTill) {
				delete(l.m, k)
			}
		}
		l.nextSweep = now.Add(l.cfg.Window)
	}
	e := l.m[key]
	if e == nil || now.After(e.windowEnd) {
		e = &memEntry{windowEnd: now.Add(l.cfg.Window)}
		l.m[key] = e
	}
	e.failures++
	if e.failures >= l.cfg.MaxFailures {
		e.lockedTill = now.Add(l.cfg.LockTTL)
		e.failures = 0
		e.windowEnd = now.Add(l.cfg.Window)
	}
}

func (l *Memory) Unlock(_ context.Context, key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.m, key)
}

// --- Redis implementation with automatic in-memory fallback ---

type Redis struct {
	cfg Config
	c   *cache.Client
	mem *Memory
}

// NewRedis wraps a cache client; when Redis is unreachable the embedded
// memory limiter answers (approximate, per-process, by design).
func NewRedis(c *cache.Client, cfg Config) *Redis {
	if cfg.MaxFailures <= 0 {
		cfg = Default
	}
	return &Redis{cfg: cfg, c: c, mem: NewMemory(cfg)}
}

const (
	lockKeyPrefix = "auth:lock:"
	failKeyPrefix = "auth:fail:"
)

func (l *Redis) Locked(ctx context.Context, key string) bool {
	ok, err := l.c.Exists(ctx, lockKeyPrefix+key)
	if err != nil {
		return l.mem.Locked(ctx, key)
	}
	if ok {
		return true
	}
	// The memory view may know a lock acquired while Redis was down.
	return l.mem.Locked(ctx, key)
}

func (l *Redis) RecordFailure(ctx context.Context, key string) {
	n, err := l.c.IncrWindow(ctx, failKeyPrefix+key, l.cfg.Window)
	if err != nil {
		l.mem.RecordFailure(ctx, key)
		return
	}
	if int(n) >= l.cfg.MaxFailures {
		_, _ = l.c.SetNX(ctx, lockKeyPrefix+key, "1", l.cfg.LockTTL)
		_ = l.c.Del(ctx, failKeyPrefix+key)
	}
}

func (l *Redis) Unlock(ctx context.Context, key string) {
	_ = l.c.Del(ctx, lockKeyPrefix+key, failKeyPrefix+key)
	l.mem.Unlock(ctx, key)
}
