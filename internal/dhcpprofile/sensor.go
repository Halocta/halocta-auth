package dhcpprofile

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"sync"
	"time"

	"halocta/internal/model"
	"halocta/internal/spool"
)

type reader interface {
	next(context.Context) (datagram, error)
	close()
}

type source struct {
	group  inputGroup
	reader reader
}

func (s source) observe(ctx context.Context, out chan<- model.DHCPObservation) error {
	var parsing bucket
	for {
		d, err := s.reader.next(ctx)
		if err != nil {
			return err
		}
		// Check the sender before interpreting a relayed payload. The same sender
		// is checked against the selected scope after decoding the client subnet.
		if s.group.listen != "" {
			allowed := false
			for _, scope := range s.group.scopes {
				if scope.peers[d.src] {
					allowed = true
					break
				}
			}
			if !allowed {
				continue
			}
		}
		if !parsing.take(time.Now(), 400, 800) {
			continue
		}
		e, ok := parseRequest(d.payload)
		if !ok {
			continue
		}
		scope, ok := s.group.match(e, d.src, d.vlan)
		if !ok {
			continue
		}
		e.Network, e.Generation, e.Source, e.VLAN = scope.Network, scope.Generation, scope.Mode, scope.VLAN
		// A stalled disk must never block the serving DHCP implementation. Receive
		// buffers and this channel are bounded; DHCP itself has its own socket.
		select {
		case out <- e:
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
}

type bucket struct {
	at     time.Time
	tokens float64
}

func (b *bucket) take(now time.Time, rate, burst float64) bool {
	if b.at.IsZero() {
		b.tokens = burst
	} else {
		b.tokens = min(burst, b.tokens+max(0, now.Sub(b.at).Seconds())*rate)
	}
	b.at = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

const (
	retention        = 10 * time.Minute
	maxRecent        = 4096
	maxQueuedBytes   = 64 << 20
	maxQueuedRecords = 40000
)

type recentEntry struct {
	key [32]byte
	at  time.Time
}
type dedupe struct {
	m      map[[32]byte]time.Time
	ring   [maxRecent]recentEntry
	cursor int
}

func (d *dedupe) seen(key [32]byte, now time.Time) bool {
	at, ok := d.m[key]
	return ok && now.Sub(at) < retention
}
func (d *dedupe) remember(key [32]byte, now time.Time) {
	if d.m == nil {
		d.m = make(map[[32]byte]time.Time, maxRecent)
	}
	old := d.ring[d.cursor]
	if d.m[old.key] == old.at {
		delete(d.m, old.key)
	}
	d.m[key] = now
	d.ring[d.cursor] = recentEntry{key, now}
	d.cursor = (d.cursor + 1) % maxRecent
}

type exporter struct {
	queue                      *spool.Spool
	root                       string
	checked                    time.Time
	queuedBytes, queuedRecords int64
	recent                     dedupe
	rate                       bucket
	warn                       time.Time
}

func (x *exporter) write(e model.DHCPObservation, now time.Time) error {
	// Dedup across retransmissions and DHCP transaction IDs, allowing successive
	// requests to enrich the record as soon as any evidence changes.
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	key := sha256.Sum256(raw)
	if x.recent.seen(key, now) || !x.rate.take(now, 50, 100) {
		return nil
	}
	if x.checked.IsZero() || now.Sub(x.checked) >= 30*time.Second {
		x.queuedRecords, x.queuedBytes, err = spool.PendingDir(x.root, spool.KindDHCPObservation)
		if err != nil {
			return err
		}
		x.checked = now
	}
	e.ObservedAt = now.UTC()
	raw, err = json.Marshal(e)
	if err != nil {
		return err
	}
	// Reserve enough for the spool's JSON record envelope and a 64-bit sequence.
	size := int64(len(raw) + 64)
	if x.queuedBytes+size > maxQueuedBytes || x.queuedRecords >= maxQueuedRecords {
		if now.Sub(x.warn) >= time.Minute {
			log.Print("DHCP observation spool at capacity; observations paused until backlog decreases")
			x.warn = now
		}
		return nil
	}
	if _, _, err = x.queue.Append([]json.RawMessage{raw}); err != nil {
		return err
	}
	x.queuedBytes += size
	x.queuedRecords++
	x.recent.remember(key, now)
	return nil
}

// Run opens every configured input before signaling readiness. All observations
// use a single writer for this node's durable, authenticated reporting queue.
func Run(parent context.Context, cfg Config, root, readyFile string) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	if root == "" {
		return errors.New("missing observation spool directory")
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	queue, err := spool.Open(ctx, root, spool.KindDHCPObservation)
	if err != nil {
		return err
	}
	defer queue.Close()
	var sources []source
	defer func() {
		for _, s := range sources {
			s.reader.close()
		}
	}()
	for _, g := range cfg.groups() {
		var r reader
		if g.listen == "" {
			r, err = openCapture(g)
		} else {
			r, err = openRelay(ctx, g)
		}
		if err != nil {
			return fmt.Errorf("open DHCP input on %s: %w", g.iface, err)
		}
		sources = append(sources, source{g, r})
	}
	if readyFile != "" {
		if err = os.WriteFile(readyFile, []byte("ready\n"), 0600); err != nil {
			return fmt.Errorf("DHCP readiness: %w", err)
		}
	}
	stream := make(chan model.DHCPObservation, 128)
	failed := make(chan error, len(sources))
	var workers sync.WaitGroup
	for _, s := range sources {
		workers.Go(func() { failed <- s.observe(ctx, stream) })
	}
	defer func() { cancel(); workers.Wait() }()
	x := exporter{root: root, queue: queue}
	for {
		select {
		case e := <-stream:
			if err := x.write(e, time.Now()); err != nil {
				return fmt.Errorf("append DHCP observation: %w", err)
			}
		case err := <-failed:
			if parent.Err() != nil {
				return nil
			}
			return fmt.Errorf("DHCP input: %w", err)
		case <-ctx.Done():
			return nil
		}
	}
}
