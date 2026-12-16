package acct

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"halocta/internal/model"
)

// captureSink records batches and can fail on demand.
type captureSink struct {
	mu      sync.Mutex
	batches [][]model.AcctEvent
	fail    bool
	// failFirst is how many writes fail before the sink recovers.
	failFirst int
}

func (c *captureSink) Write(_ context.Context, ev []model.AcctEvent) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.fail || c.failFirst > 0 {
		if c.failFirst > 0 {
			c.failFirst--
		}
		return io.ErrClosedPipe
	}
	c.batches = append(c.batches, append([]model.AcctEvent(nil), ev...))
	return nil
}

func (c *captureSink) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, b := range c.batches {
		n += len(b)
	}
	return n
}

func discLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestWriterBatchesAndStampsNode(t *testing.T) {
	sink := &captureSink{}
	w := NewWriter(sink, "node-1", stampNode, discLogger(), 1000, 3, time.Hour) // flush by size
	ctx, cancel := context.WithCancel(context.Background())
	go w.Start(ctx)
	defer cancel()

	for i := 0; i < 6; i++ { // two full batches
		w.Record(model.AcctEvent{Kind: "start", Username: "alice"})
	}
	deadline := time.Now().Add(2 * time.Second)
	for sink.total() < 6 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if sink.total() != 6 {
		t.Fatalf("sink got %d events, want 6", sink.total())
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.batches) < 2 {
		t.Fatalf("expected multiple batches, got %d", len(sink.batches))
	}
	for _, b := range sink.batches {
		for _, ev := range b {
			if ev.Node != "stamped" {
				t.Fatalf("event missing node stamp: %+v", ev)
			}
		}
	}
}

func TestWriterFlushesOnInterval(t *testing.T) {
	sink := &captureSink{}
	w := NewWriter(sink, "n", stampNode, discLogger(), 1000, 100, 20*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	go w.Start(ctx)

	w.Record(model.AcctEvent{Kind: "stop"})
	deadline := time.Now().Add(2 * time.Second)
	for sink.total() < 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	if sink.total() != 1 {
		t.Fatalf("interval flush delivered %d events, want 1", sink.total())
	}
}

func TestWriterFlushesOnShutdown(t *testing.T) {
	sink := &captureSink{}
	w := NewWriter(sink, "n", stampNode, discLogger(), 1000, 100, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Start(ctx); close(done) }()

	w.Record(model.AcctEvent{Kind: "update"})
	cancel()
	<-done
	if sink.total() != 1 {
		t.Fatalf("shutdown flush delivered %d events, want 1", sink.total())
	}
}

func TestWriterDropsOldestWhenFull(t *testing.T) {
	sink := &captureSink{}
	// Queue of 2, flush loop not running: Record must not block.
	w := NewWriter(sink, "n", stampNode, discLogger(), 2, 100, time.Hour)
	for i := 0; i < 5; i++ {
		w.Record(model.AcctEvent{Kind: "start", Username: "u"})
	}
	_, dropped := w.Stats()
	if dropped < 3 {
		t.Fatalf("dropped = %d, want at least 3 (queue capacity 2)", dropped)
	}
}

func TestWriterCountsFailedBatches(t *testing.T) {
	sink := &captureSink{fail: true}
	w := NewWriter(sink, "n", stampNode, discLogger(), 100, 1, 10*time.Millisecond)
	w.retryPause = time.Millisecond // a failing batch is given up quickly here
	ctx, cancel := context.WithCancel(context.Background())
	go w.Start(ctx)
	defer cancel()

	for i := 0; i < 3; i++ {
		w.Record(model.AcctEvent{Kind: "start"})
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, dropped := w.Stats(); dropped >= 3 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	if _, dropped := w.Stats(); dropped < 3 {
		t.Fatalf("failed batches not counted: dropped = %d", dropped)
	}
}

func stampNode(e model.AcctEvent) model.AcctEvent { e.Node = "stamped"; return e }

// TestWriterRetriesBeforeDropping: a batch whose write fails a few times
// is retried and then stored once; it is not dropped at the first failure.
func TestWriterRetriesBeforeDropping(t *testing.T) {
	sink := &captureSink{failFirst: 3}
	w := NewWriter(sink, "n", stampNode, discLogger(), 100, 1, 10*time.Millisecond)
	w.retryPause = time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Start(ctx)

	w.Record(model.AcctEvent{Kind: "start", Username: "kim"})
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sink.total() == 0 {
		time.Sleep(2 * time.Millisecond)
	}
	if got := sink.total(); got != 1 {
		t.Fatalf("events stored = %d, want 1 (the batch written once after retries)", got)
	}
	if _, dropped := w.Stats(); dropped != 0 {
		t.Errorf("a batch that succeeded on retry was counted as dropped: %d", dropped)
	}
}

// TestWriterDurableWaitsForTheDisk: a durable writer's Record returns only
// once the event has been written, so nothing answered is ever only in
// memory. Events that arrive together share one write.
func TestWriterDurableWaitsForTheDisk(t *testing.T) {
	gate := make(chan struct{})
	sink := &gatedSink{gate: gate, inner: &captureSink{}}
	w := NewWriter(sink, "n", stampNode, discLogger(), 100, 10, time.Hour) // batch 10: three events can share a write
	w.MakeDurable()
	w.groupDelay = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Start(ctx)

	returned := make(chan struct{}, 3)
	for i := 0; i < 3; i++ {
		go func() {
			w.Record(model.AcctEvent{Kind: "start"})
			returned <- struct{}{}
		}()
	}
	// The sink is holding its first write: no Record may have returned.
	select {
	case <-returned:
		t.Fatal("Record returned before the event was written")
	case <-time.After(50 * time.Millisecond):
	}
	if writes := sink.calls(); writes != 1 {
		t.Fatalf("the sink was called %d times, want one write holding the batch", writes)
	}
	close(gate)
	for i := 0; i < 3; i++ {
		select {
		case <-returned:
		case <-time.After(2 * time.Second):
			t.Fatal("Record did not return once the write went through")
		}
	}
	if got := sink.inner.total(); got != 3 {
		t.Errorf("events written = %d, want 3", got)
	}
	if writes := sink.calls(); writes != 1 {
		t.Errorf("three events arriving together took %d writes, want 1", writes)
	}
}

// gatedSink holds its first write until gate is closed, then passes
// everything to inner.
type gatedSink struct {
	gate   chan struct{}
	once   sync.Once
	inner  *captureSink
	callsN atomic.Int64
}

func (g *gatedSink) Write(ctx context.Context, ev []model.AcctEvent) error {
	g.callsN.Add(1)
	g.once.Do(func() {
		select {
		case <-g.gate:
		case <-ctx.Done():
		}
	})
	return g.inner.Write(ctx, ev)
}

func (g *gatedSink) calls() int64 { return g.callsN.Load() }

// TestWriterDurableGivesUpOnAHungDisk: when the disk never answers, Record
// does not keep the device waiting for ever, and the wait is counted.
func TestWriterDurableGivesUpOnAHungDisk(t *testing.T) {
	w := NewWriter(&hungSink{}, "n", stampNode, discLogger(), 100, 1, time.Hour)
	w.MakeDurable()
	w.durableWait = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go w.Start(ctx)

	began := time.Now()
	w.Record(model.AcctEvent{Kind: "start"})
	if took := time.Since(began); took > time.Second {
		t.Fatalf("Record waited %v on a disk that never answers", took)
	}
	if n := w.TimedOut(); n != 1 {
		t.Errorf("waits given up = %d, want 1: a hung disk must show up", n)
	}
}

// hungSink blocks until its context ends: a disk that never answers.
type hungSink struct{}

func (hungSink) Write(ctx context.Context, _ []model.AcctEvent) error {
	<-ctx.Done()
	return ctx.Err()
}
