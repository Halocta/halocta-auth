// Package rsso forwards accounting identity mappings on the receiving site node.
package rsso

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	"halocta/internal/model"
)

const Marker = "Halocta-accounting-forward"
const retention = 24 * time.Hour

type Event struct {
	NAS, Sender, ID, User, IP, Station, Status string
	Group                                      []byte
	At                                         int64
	Seconds                                    uint32
}
type sessionState struct {
	Event
	Ended bool
	Began int64
}
type owner struct {
	Suppressed string `json:"suppressed,omitempty"`
	Mapping    Event  `json:"mapping,omitempty"`
	Session    string
	Began      int64
	Sequence   uint64
	Updated    int64
}
type Relay struct {
	db      *bolt.DB
	targets func() []model.AccountingTarget
	send    func(context.Context, model.AccountingTarget, Event) error
	log     *slog.Logger
	wg      sync.WaitGroup
}

func Open(dir string, targets func() []model.AccountingTarget, log *slog.Logger) (*Relay, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	db, err := bolt.Open(filepath.Join(dir, "accounting-forward.db"), 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	return &Relay{db: db, targets: targets, log: log, send: sendAccounting}, nil
}
func (r *Relay) Close() error { r.wg.Wait(); return r.db.Close() }
func key(t model.AccountingTarget) []byte {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d/%s", t.ID, t.Address, t.Port, t.Kind)))
	return sum[:]
}
func seq(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func encode(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}
func read(b *bolt.Bucket, k []byte, out any) error {
	if data := b.Get(k); data != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}
func bucket(tx *bolt.Tx, t model.AccountingTarget) (*bolt.Bucket, error) {
	b, err := tx.CreateBucketIfNotExists(key(t))
	if err != nil {
		return nil, err
	}
	for _, n := range []string{"sessions", "owners", "pending"} {
		if _, err = b.CreateBucketIfNotExists([]byte(n)); err != nil {
			return nil, err
		}
	}
	return b, nil
}
func stat(b *bolt.Bucket, change func(*model.AccountingForwardStatus)) error {
	var s model.AccountingForwardStatus
	if err := read(b, []byte("status"), &s); err != nil {
		return err
	}
	change(&s)
	return b.Put([]byte("status"), encode(s))
}
func skip(b *bolt.Bucket, reason string) error {
	return stat(b, func(s *model.AccountingForwardStatus) { s.Skipped++; s.LastSkip = reason })
}
func (r *Relay) Record(e Event) error {
	targets := r.targets()
	if len(targets) == 0 {
		return nil
	}
	if e.Status != "start" && e.Status != "update" && e.Status != "stop" {
		return nil
	}
	now := time.Now().Unix()
	if e.At <= 0 || e.At > now+60 {
		e.At = now
	}
	return r.db.Update(func(tx *bolt.Tx) error {
		for _, t := range targets {
			if !t.Enabled {
				continue
			}
			b, err := bucket(tx, t)
			if err != nil {
				return err
			}
			if err = apply(b, t, e, now); err != nil {
				return err
			}
		}
		return nil
	})
}
func validIP(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4() && ip.IsGlobalUnicast()
}
func apply(b *bolt.Bucket, t model.AccountingTarget, e Event, now int64) error {
	if e.At < now-int64(retention.Seconds()) {
		return skip(b, "expired")
	}
	if !validIP(e.Sender) || e.ID == "" || len(e.ID) > 253 || len(e.User) > 253 || len(e.Station) > 253 || len(e.Group) > 253 {
		return skip(b, "invalid-session")
	}
	sessions := b.Bucket([]byte("sessions"))
	owners := b.Bucket([]byte("owners"))
	// NAS-IP scopes sessions behind a RADIUS proxy; sender is the authenticated network peer.
	sid := string(encode([]string{e.Sender, e.NAS, e.ID}))
	var previous sessionState
	if err := read(sessions, []byte(sid), &previous); err != nil {
		return err
	}
	if previous.At > e.At || previous.Ended && (e.Status != "start" || e.At <= previous.At) {
		return skip(b, "superseded")
	}
	if previous.Ended {
		previous = sessionState{}
	}
	if previous.User != "" && e.User != "" && e.User != previous.User {
		return skip(b, "identity-conflict")
	}
	if e.User == "" {
		e.User = previous.User
	}
	if e.Station == "" {
		e.Station = previous.Station
	}
	if len(e.Group) == 0 {
		e.Group = previous.Group
	}
	if e.IP == "" || e.IP == "0.0.0.0" {
		e.IP = previous.IP
	}
	began := previous.Began
	if began == 0 {
		began = e.At - int64(e.Seconds)
	}
	entry := sessionState{Event: e, Began: began, Ended: e.Status == "stop"}
	if err := sessions.Put([]byte(sid), encode(entry)); err != nil {
		return err
	}
	if previous.IP != "" && previous.IP != e.IP {
		old := previous.Event
		old.Status = "stop"
		old.At = e.At
		if err := queueStop(b, old, sid); err != nil {
			return err
		}
	}
	if e.Status == "stop" {
		return queueStop(b, e, sid)
	}
	if !validIP(e.IP) {
		return skip(b, "missing-ip")
	}
	var o owner
	if err := read(owners, []byte(e.IP), &o); err != nil {
		return err
	}
	if o.Session != sid && o.Suppressed != sid && o.Updated != 0 && (began < o.Began || began == o.Began && e.Status != "start") {
		return skip(b, "superseded")
	}
	if reason := ineligible(t, e); reason != "" {
		// A new, excluded user can inherit a DHCP address with a live firewall mapping.
		// Withdraw using the attributes of the last eligible identity.
		o.Suppressed, o.Began, o.Updated = sid, began, e.At
		if o.Session != "" {
			stop := o.Mapping
			stop.Status, stop.At = "stop", e.At
			o.Session = ""
			if err := queue(b, stop, o, o.Sequence); err != nil {
				return err
			}
		} else if err := owners.Put([]byte(e.IP), encode(o)); err != nil {
			return err
		}
		return skip(b, reason)
	}
	if o.Session != sid || t.Kind == "fortigate" || e.Status == "start" {
		e.Status = "start"
	} else if o.Sequence != 0 {
		var pending Event
		if err := read(b.Bucket([]byte("pending")), seq(o.Sequence), &pending); err != nil {
			return err
		}
		if pending.Status == "start" {
			e.Status = "start"
		}
	}
	return queue(b, e, owner{Session: sid, Began: began, Updated: e.At, Mapping: e}, o.Sequence)
}
func ineligible(t model.AccountingTarget, e Event) string {
	if e.User == "" {
		return "missing-user"
	}
	if len(t.Groups) > 0 && !slices.Contains(t.Groups, string(e.Group)) {
		if len(e.Group) == 0 {
			return "missing-class"
		}
		return "group-filtered"
	}
	if t.Kind == "fortigate" && e.Station == "" {
		return "missing-station"
	}
	return ""
}

func queueStop(b *bolt.Bucket, e Event, sid string) error {
	if !validIP(e.IP) {
		return nil
	}
	var o owner
	if err := read(b.Bucket([]byte("owners")), []byte(e.IP), &o); err != nil {
		return err
	}
	if o.Session != sid {
		return nil
	}
	o.Session = ""
	o.Updated = e.At
	stop := o.Mapping
	stop.Status, stop.At = "stop", e.At
	return queue(b, stop, o, o.Sequence)
}
func queue(b *bolt.Bucket, e Event, o owner, prior uint64) error {
	pending := b.Bucket([]byte("pending"))
	if prior != 0 {
		if err := pending.Delete(seq(prior)); err != nil {
			return err
		}
	}
	n, err := pending.NextSequence()
	if err != nil {
		return err
	}
	o.Sequence = n
	if err = pending.Put(seq(n), encode(e)); err != nil {
		return err
	}
	return b.Bucket([]byte("owners")).Put([]byte(e.IP), encode(o))
}
func (r *Relay) Status() map[string]model.AccountingForwardStatus {
	out := map[string]model.AccountingForwardStatus{}
	_ = r.db.View(func(tx *bolt.Tx) error {
		for _, t := range r.targets() {
			var s model.AccountingForwardStatus
			if b := tx.Bucket(key(t)); b != nil {
				if err := read(b, []byte("status"), &s); err != nil {
					return err
				}
				s.Pending = b.Bucket([]byte("pending")).Stats().KeyN
			}
			out[t.ID] = s
		}
		return nil
	})
	return out
}

// Run starts independent ordered senders so one unreachable destination cannot delay another.
func (r *Relay) Run(ctx context.Context) {
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		type worker struct {
			cancel context.CancelFunc
			done   chan struct{}
		}
		workers := map[string]worker{}
		lastGC := time.Time{}
		defer func() {
			for _, w := range workers {
				w.cancel()
				<-w.done
			}
		}()
		for {
			live := map[string]bool{}
			for _, t := range r.targets() {
				if !t.Enabled {
					continue
				}
				k := string(key(t))
				live[k] = true
				if _, ok := workers[k]; !ok {
					child, cancel := context.WithCancel(ctx)
					done := make(chan struct{})
					workers[k] = worker{cancel, done}
					go func() { defer close(done); r.work(child, k) }()
				}
			}
			removed := false
			for k, w := range workers {
				if !live[k] {
					w.cancel()
					<-w.done
					delete(workers, k)
					removed = true
				}
			}
			if removed || time.Since(lastGC) > time.Hour {
				if err := r.clean(); err != nil {
					r.log.Error("accounting forwarding cleanup", "err", err)
				}
				lastGC = time.Now()
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
func (r *Relay) work(ctx context.Context, k string) {
	delay := time.Duration(0)
	backoff := time.Second
	for ctx.Err() == nil {
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
		}
		var t model.AccountingTarget
		for _, v := range r.targets() {
			if v.Enabled && string(key(v)) == k {
				t = v
				break
			}
		}
		if t.ID == "" {
			return
		}
		pending, err := r.deliver(ctx, t)
		if err != nil {
			delay = backoff
			backoff = min(backoff*2, time.Minute)
		} else {
			backoff = time.Second
			if pending {
				delay = 0
			} else {
				delay = time.Second
			}
		}
	}
}
func (r *Relay) deliver(ctx context.Context, t model.AccountingTarget) (bool, error) {
	var e Event
	var n uint64
	err := r.db.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(key(t)); b != nil {
			k, v := b.Bucket([]byte("pending")).Cursor().First()
			if k != nil {
				n = binary.BigEndian.Uint64(k)
				return json.Unmarshal(v, &e)
			}
		}
		return nil
	})
	if err != nil || n == 0 {
		return false, err
	}
	expired := time.Since(time.Unix(e.At, 0)) > retention
	var sendErr error
	// Re-check the current allow-list before sending a retained mapping after an outage.
	if e.Status != "stop" && len(t.Groups) > 0 && !slices.Contains(t.Groups, string(e.Group)) {
		e.Status = "stop"
	}
	if !expired {
		sendErr = r.send(ctx, t, e)
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	err = r.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(key(t))
		if b == nil {
			return nil
		}
		if sendErr != nil {
			return stat(b, func(s *model.AccountingForwardStatus) { s.Error = sendErr.Error() })
		}
		p := b.Bucket([]byte("pending"))
		if err := p.Delete(seq(n)); err != nil {
			return err
		}
		owners := b.Bucket([]byte("owners"))
		var o owner
		if err := read(owners, []byte(e.IP), &o); err != nil {
			return err
		}
		if o.Sequence == n {
			o.Sequence = 0
			if err := owners.Put([]byte(e.IP), encode(o)); err != nil {
				return err
			}
		}
		if expired {
			return skip(b, "expired")
		}
		return stat(b, func(s *model.AccountingForwardStatus) { s.Sent++; s.LastAck = time.Now().Unix(); s.Error = "" })
	})
	return true, errors.Join(err, sendErr)
}
func (r *Relay) clean() error {
	cutoff := time.Now().Add(-retention).Unix()
	return r.db.Update(func(tx *bolt.Tx) error {
		live := r.targets()
		if live == nil {
			return nil
		} // No usable node snapshot yet.
		var obsolete [][]byte
		err := tx.ForEach(func(k []byte, b *bolt.Bucket) error {
			if !slices.ContainsFunc(live, func(t model.AccountingTarget) bool { return t.Enabled && bytes.Equal(key(t), k) }) {
				obsolete = append(obsolete, bytes.Clone(k))
				return nil
			}
			for _, table := range []string{"owners", "sessions"} {
				child := b.Bucket([]byte(table))
				c := child.Cursor()
				var dead [][]byte
				for id, v := c.First(); id != nil; id, v = c.Next() {
					var stale bool
					if table == "owners" {
						var o owner
						if err := json.Unmarshal(v, &o); err != nil {
							return err
						}
						stale = o.Sequence == 0 && o.Updated < cutoff
					} else {
						var s sessionState
						if err := json.Unmarshal(v, &s); err != nil {
							return err
						}
						stale = s.At < cutoff
					}
					if stale {
						dead = append(dead, bytes.Clone(id))
					}
				}
				for _, id := range dead {
					if err := child.Delete(id); err != nil {
						return err
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, k := range obsolete {
			if err := tx.DeleteBucket(k); err != nil {
				return err
			}
		}
		return nil
	})
}
