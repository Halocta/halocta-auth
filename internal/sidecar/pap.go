package sidecar

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"halocta/internal/model"
	"halocta/internal/snapshot"
)

const maxPending = 4096

type papBinding struct {
	access   string
	username string
	nas      string
	sender   string
}

func (r authRequest) binding(endpoint *model.RadiusEndpointInfo) papBinding {
	var access string
	if endpoint != nil {
		access = endpoint.AccessType
	}
	return papBinding{access: access, username: r.Username, nas: r.NASIP, sender: r.SenderIP}
}

type challenge struct {
	binding  papBinding
	verified snapshot.Resolved
	version  int64
	expires  time.Time
}

type challenges struct {
	mu    sync.Mutex
	items map[string]challenge
}

func (c *challenges) issue(binding papBinding, snap *snapshot.Snapshot, now time.Time, verified snapshot.Resolved) (string, error) {
	var random [24]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(random[:])
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= maxPending {
		for id, item := range c.items {
			if !now.Before(item.expires) || item.version != snap.Version {
				delete(c.items, id)
			}
		}
		if len(c.items) >= maxPending {
			return "", errors.New("too many pending challenges")
		}
	}
	c.items[token] = challenge{verified: verified, binding: binding, version: snap.Version, expires: now.Add(90 * time.Second)}
	return token, nil
}

func (c *challenges) consume(token string, binding papBinding, snap *snapshot.Snapshot, now time.Time) (snapshot.Resolved, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	item, exists := c.items[token]
	if !exists || item.binding != binding {
		return snapshot.Resolved{}, false
	}
	delete(c.items, token)
	return item.verified, item.version == snap.Version && now.Before(item.expires)
}

type papCacheEntry struct {
	user    snapshot.Resolved
	version int64
	expires time.Time
}

type papCache struct {
	mu    sync.Mutex
	key   [32]byte
	ttl   time.Duration
	items map[[sha256.Size]byte]papCacheEntry
}

func newPAPCache(ttl time.Duration) (*papCache, error) {
	cache := &papCache{ttl: min(ttl, 5*time.Second), items: make(map[[sha256.Size]byte]papCacheEntry)}
	if _, err := rand.Read(cache.key[:]); err != nil {
		return nil, err
	}
	return cache, nil
}

func (c *papCache) check(ctx context.Context, snap *snapshot.Snapshot, username, password string) (snapshot.Resolved, snapshot.Verdict) {
	if c == nil || !snap.Directory.LocalOnly() {
		return snap.Directory.Check(ctx, username, password)
	}
	mac := hmac.New(sha256.New, c.key[:])
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(username)))
	mac.Write(size[:])
	mac.Write([]byte(username))
	mac.Write([]byte(password))
	var key [sha256.Size]byte
	mac.Sum(key[:0])
	c.mu.Lock()
	item, found := c.items[key]
	c.mu.Unlock()
	if found && item.version == snap.Version && time.Now().Before(item.expires) {
		if _, ok := snap.Directory.Lookup(ctx, username); !ok {
			return snapshot.Resolved{Source: "local"}, snapshot.VerdictRefused
		}
		return item.user, snapshot.VerdictGranted
	}
	res, verdict := snap.Directory.Check(ctx, username, password)
	if verdict == snapshot.VerdictGranted {
		c.mu.Lock()
		now := time.Now()
		if len(c.items) >= maxPending {
			for key, entry := range c.items {
				if entry.version != snap.Version || !now.Before(entry.expires) {
					delete(c.items, key)
				}
			}
		}
		if len(c.items) < maxPending {
			c.items[key] = papCacheEntry{user: res, version: snap.Version, expires: now.Add(c.ttl)}
		}
		c.mu.Unlock()
	}
	return res, verdict
}
