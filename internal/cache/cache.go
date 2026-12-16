// Package cache wraps the Redis client with the two protections from
// docs/design.md section 7.3: a short per-call timeout and a circuit
// breaker that skips Redis when it is failing, so the authentication path
// degrades instead of stalling. Single-node and Sentinel topologies are
// both supported; Cluster is deliberately not (section 7.3).
package cache

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// Options selects the topology. Either Addr (single node) or
// Sentinels+MasterSet (Sentinel) must be set.
type Options struct {
	Addr      string
	Sentinels []string
	MasterSet string
	Password  string
	Username  string
	TLSConfig *tls.Config
}

const (
	callTimeout = 150 * time.Millisecond
	breakerCap  = 5                // consecutive failures before opening
	breakerOpen = 10 * time.Second // how long the breaker stays open
)

// ErrUnavailable reports the breaker is open: callers should use their
// in-process fallback.
var ErrUnavailable = errors.New("cache: circuit breaker open")

// Client is a Redis client with timeout and breaker semantics.
type Client struct {
	rdb       redis.UniversalClient
	failures  atomic.Int64
	openUntil atomic.Int64 // unix nano
}

// New connects and pings.
func New(ctx context.Context, opt Options) (*Client, error) {
	u := &redis.UniversalOptions{Username: opt.Username, Password: opt.Password, TLSConfig: opt.TLSConfig}
	switch {
	case len(opt.Sentinels) > 0:
		u.Addrs = opt.Sentinels
		u.MasterName = opt.MasterSet
	case opt.Addr != "":
		u.Addrs = []string{opt.Addr}
	default:
		return nil, errors.New("cache: Addr or Sentinels required")
	}
	rdb := redis.NewUniversalClient(u)
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := rdb.Ping(pingCtx).Err(); err != nil {
		_ = rdb.Close()
		return nil, err
	}
	return &Client{rdb: rdb}, nil
}

// Close releases the connection pool.
func (c *Client) Close() error { return c.rdb.Close() }

// call runs fn with the breaker check and a per-call timeout. The supplied
// context is wrapped, so cancellation from the caller still applies.
func (c *Client) call(ctx context.Context, fn func(ctx context.Context) error) error {
	if c.openUntil.Load() > time.Now().UnixNano() {
		return ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	err := fn(ctx)
	if err == nil {
		c.failures.Store(0)
	} else if c.failures.Add(1) >= breakerCap {
		c.openUntil.Store(time.Now().Add(breakerOpen).UnixNano())
		c.failures.Store(0)
	}
	return err
}

// --- primitives used by the rate limiter, session registry and notifier ---

// IncrWindow increments a counter and applies the window TTL on first hit,
// returning the current count.
func (c *Client) IncrWindow(ctx context.Context, key string, window time.Duration) (int64, error) {
	var n int64
	err := c.call(ctx, func(ctx context.Context) error {
		v, err := c.rdb.Incr(ctx, key).Result()
		if err != nil {
			return err
		}
		n = v
		if v == 1 {
			return c.rdb.Expire(ctx, key, window).Err()
		}
		return nil
	})
	return n, err
}

// SetNX stores value only when the key is new.
func (c *Client) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	var ok bool
	err := c.call(ctx, func(ctx context.Context) error {
		v, err := c.rdb.SetNX(ctx, key, value, ttl).Result()
		ok = v
		return err
	})
	return ok, err
}

// Exists reports whether any of the keys exist.
func (c *Client) Exists(ctx context.Context, keys ...string) (bool, error) {
	var exists bool
	err := c.call(ctx, func(ctx context.Context) error {
		n, err := c.rdb.Exists(ctx, keys...).Result()
		exists = n > 0
		return err
	})
	return exists, err
}

// Del removes keys.
func (c *Client) Del(ctx context.Context, keys ...string) error {
	return c.call(ctx, func(ctx context.Context) error {
		return c.rdb.Del(ctx, keys...).Err()
	})
}

// IndexAdd adds member to the index set and stores its JSON with a TTL.
// Sessions self-expire; the index TTL renews on every add.
func (c *Client) IndexAdd(ctx context.Context, index, member, value string, ttl time.Duration) error {
	return c.call(ctx, func(ctx context.Context) error {
		pipe := c.rdb.TxPipeline()
		pipe.Set(ctx, "item:"+index+":"+member, value, ttl)
		pipe.SAdd(ctx, index, member)
		pipe.Expire(ctx, index, ttl)
		_, err := pipe.Exec(ctx)
		return err
	})
}

// IndexRemove drops a member's payload and its index entry.
func (c *Client) IndexRemove(ctx context.Context, index, member string) error {
	return c.call(ctx, func(ctx context.Context) error {
		pipe := c.rdb.TxPipeline()
		pipe.Del(ctx, "item:"+index+":"+member)
		pipe.SRem(ctx, index, member)
		_, err := pipe.Exec(ctx)
		return err
	})
}

// IndexList returns up to limit members and their stored JSON values.
func (c *Client) IndexList(ctx context.Context, index string, limit int) (map[string]string, error) {
	var out map[string]string
	err := c.call(ctx, func(ctx context.Context) error {
		members, err := c.rdb.SMembers(ctx, index).Result()
		if err != nil {
			return err
		}
		out = make(map[string]string, len(members))
		for i, m := range members {
			if i >= limit {
				break
			}
			if v, err := c.rdb.Get(ctx, "item:"+index+":"+m).Result(); err == nil {
				out[m] = v
			}
		}
		return nil
	})
	return out, err
}

// Publish broadcasts a message on a channel. Best effort: a failed publish
// must never fail the management write that triggered it.
func (c *Client) Publish(ctx context.Context, channel, message string) error {
	return c.call(ctx, func(ctx context.Context) error {
		return c.rdb.Publish(ctx, channel, message).Err()
	})
}

// Subscribe returns a live subscription; go-redis reconnects it
// automatically, so the 5-second version poll stays the only fallback
// needed.
func (c *Client) Subscribe(ctx context.Context, channel string) *redis.PubSub {
	return c.rdb.Subscribe(ctx, channel)
}

// Available reports whether the breaker is closed.
func (c *Client) Available() bool {
	return c.openUntil.Load() <= time.Now().UnixNano()
}

// PublishNotifier implements the adminapi.Notifier interface by publishing
// the new config version (docs/design.md section 7.2).
type PublishNotifier struct {
	C       *Client
	Channel string
}

// NotifyConfigChanged implements adminapi.Notifier.
func (p PublishNotifier) NotifyConfigChanged(ctx context.Context, version int64) error {
	return p.C.Publish(ctx, p.Channel, strconv.FormatInt(version, 10))
}

// Watch subscribes to a channel and calls onMsg for every message,
// reconnecting forever until ctx is done. This is the fast channel of the
// dual-path config update (section 7.2); the version poll is the fallback.
func (c *Client) Watch(ctx context.Context, channel string, log *slog.Logger, onMsg func(string)) {
	go func() {
		for ctx.Err() == nil {
			if !c.pump(ctx, channel, log, onMsg) {
				return // ctx cancelled
			}
			time.Sleep(2 * time.Second)
		}
	}()
}

// pump runs one subscription lifecycle; false means ctx is done.
func (c *Client) pump(ctx context.Context, channel string, log *slog.Logger, onMsg func(string)) bool {
	sub := c.Subscribe(ctx, channel)
	defer sub.Close()
	if _, err := sub.Receive(ctx); err != nil { // blocks until subscribed
		if ctx.Err() != nil {
			return false
		}
		if log != nil {
			log.Warn("redis subscribe failed, retrying", "channel", channel, "err", err)
		}
		return true
	}
	for {
		select {
		case <-ctx.Done():
			return false
		case msg, ok := <-sub.Channel():
			if !ok {
				return true // connection dropped, resubscribe
			}
			if onMsg != nil {
				onMsg(msg.Payload)
			}
		}
	}
}

// FromFlags builds a client from the common flag triple: a single address
// or a Sentinel list plus master set. Both empty returns nil, nil (Redis
// not configured).
func FromFlags(ctx context.Context, addr, sentinelsCSV, masterSet string) (*Client, error) {
	if addr == "" && sentinelsCSV == "" {
		return nil, nil
	}
	opt := Options{Addr: addr, MasterSet: masterSet, Password: os.Getenv("HALOCTA_REDIS_PASSWORD")}
	if sentinelsCSV != "" {
		opt.Sentinels = strings.Split(sentinelsCSV, ",")
		opt.Addr = ""
	}
	return New(ctx, opt)
}

// FromTLSURL connects the management API to a single external Redis using ACLs
// and a private CA. Avoid returning URL parsing errors that include credentials.
func FromTLSURL(ctx context.Context, address, caFile string) (*Client, error) {
	u, err := url.Parse(address)
	if err != nil || u.Scheme != "rediss" || u.Hostname() == "" || u.Port() == "" || u.User == nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, errors.New("expected an authenticated rediss endpoint with an explicit port")
	}
	password, ok := u.User.Password()
	if !ok || password == "" || u.User.Username() == "" {
		return nil, errors.New("external Redis requires an ACL username and password")
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, errors.New("cannot read the external Redis CA")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("invalid external Redis CA")
	}
	return New(ctx, Options{Addr: net.JoinHostPort(u.Hostname(), u.Port()), Username: u.User.Username(), Password: password,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: u.Hostname()}})
}

// NotifyChannel is the pub/sub channel carrying config versions.
const NotifyChannel = "cfg:notify"
