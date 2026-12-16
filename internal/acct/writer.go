// Package acct buffers accounting events and writes them in batches
// (docs/design.md section 5.2). Availability of authentication comes
// first: when the queue is full the oldest events are dropped and counted,
// never does the writer block the protocol handlers.
//
// A site node makes its writers durable (MakeDurable): there Record waits
// until the event is written, so what was answered to a device is on disk
// before the answer goes out, and a crash cannot take it.
package acct

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

// Defaults from docs/design.md section 5.2.
const (
	DefaultQueue    = 100_000
	DefaultBatch    = 500
	DefaultInterval = 200 * time.Millisecond
)

// Sink persists batches of one event type; both the TACACS+ and the RADIUS
// writers use it.
type Sink[T any] interface {
	Write(ctx context.Context, batch []T) error
}

// entry is one event on its way to the sink. done, when set, is closed once
// the event has been written — or given up on — for a Record that waits.
type entry[T any] struct {
	ev   T
	done chan struct{}
}

// Writer batches events of type T toward a Sink.
type Writer[T any] struct {
	sink     Sink[T]
	node     string
	stamp    func(T) T // decorates events on enqueue (e.g. node id); nil = as-is
	ch       chan entry[T]
	batch    int
	interval time.Duration
	// retryPause is the first pause between attempts to write a failing
	// batch; each further one doubles.
	retryPause time.Duration
	// durable makes Record wait until the event is written. groupDelay is
	// how long the first event of a write waits for others to join it, so
	// one write covers them all. durableWait bounds that wait: a hung disk
	// must not keep a device waiting past its own timeout.
	durable     bool
	groupDelay  time.Duration
	durableWait time.Duration
	// done is closed once Start has flushed the remainder and returned.
	done      chan struct{}
	log       *slog.Logger
	dropped   atomic.Uint64
	timedOuts atomic.Uint64
}

// NewWriter builds a writer; call Start to run the flush loop. stamp may be
// nil.
func NewWriter[T any](sink Sink[T], node string, stamp func(T) T, log *slog.Logger, queue, batch int, interval time.Duration) *Writer[T] {
	if queue <= 0 {
		queue = DefaultQueue
	}
	if batch <= 0 {
		batch = DefaultBatch
	}
	if interval <= 0 {
		interval = DefaultInterval
	}
	return &Writer[T]{
		sink: sink, node: node, stamp: stamp, ch: make(chan entry[T], queue),
		batch: batch, interval: interval, log: log,
		// The pauses start at 100 ms and double: five attempts cover
		// about three seconds in all.
		retryPause: 100 * time.Millisecond,
		groupDelay: 5 * time.Millisecond, durableWait: 5 * time.Second,
		done: make(chan struct{}),
	}
}

// MakeDurable has Record wait, from now on, until the event is written.
// Call it before Start.
func (w *Writer[T]) MakeDurable() { w.durable = true }

// Start runs the flush loop until ctx is cancelled, then flushes the
// remainder. Run it in its own goroutine. Done is closed when the
// remainder has been flushed, so a caller leaving can wait for it.
func (w *Writer[T]) Start(ctx context.Context) {
	defer close(w.done)
	t := time.NewTicker(w.interval)
	defer t.Stop()
	buf := make([]entry[T], 0, w.batch)
	for {
		select {
		case ev := <-w.ch:
			buf = append(buf, ev)
			if len(buf) >= w.batch {
				w.flush(ctx, buf)
				buf = buf[:0]
				continue
			}
			if !w.durable {
				continue
			}
			// Write now rather than at the next tick: a caller is waiting
			// for this event to be on disk. Events arriving within
			// groupDelay share the write.
			join := time.NewTimer(w.groupDelay)
		collect:
			for len(buf) < w.batch {
				select {
				case ev := <-w.ch:
					buf = append(buf, ev)
				case <-join.C:
					break collect
				case <-ctx.Done():
					break collect
				}
			}
			join.Stop()
			w.flush(ctx, buf)
			buf = buf[:0]
		case <-t.C:
			if len(buf) > 0 {
				w.flush(ctx, buf)
				buf = buf[:0]
			}
		case <-ctx.Done():
			for {
				select {
				case ev := <-w.ch:
					buf = append(buf, ev)
					if len(buf) >= w.batch {
						w.flush(context.Background(), buf)
						buf = buf[:0]
					}
				default:
					if len(buf) > 0 {
						w.flush(context.Background(), buf)
					}
					return
				}
			}
		}
	}
}

// flush writes one batch and tells whoever waits for its events.
func (w *Writer[T]) flush(ctx context.Context, batch []entry[T]) {
	events := make([]T, len(batch))
	for i := range batch {
		events[i] = batch[i].ev
	}
	if err := w.write(ctx, events); err != nil {
		w.dropped.Add(uint64(len(batch)))
		w.log.Error("acct batch dropped", "events", len(events), "err", err,
			"dropped_total", w.dropped.Load())
	}
	// Written or given up on, the waiter is let go either way.
	for _, e := range batch {
		if e.done != nil {
			close(e.done)
		}
	}
}

// write stores one batch, and does not let it go at the first failure: it
// retries with backoff for about three seconds, which covers a hiccup,
// before reporting the last error — authentication must stay available
// even when events cannot be recorded.
func (w *Writer[T]) write(ctx context.Context, events []T) error {
	var err error
	for attempt := 0; attempt < 5; attempt++ {
		if attempt > 0 {
			pause := time.Duration(1<<uint(attempt)) * w.retryPause
			select {
			case <-ctx.Done():
			case <-time.After(pause):
			}
		}
		if err = w.sink.Write(ctx, events); err == nil {
			return nil
		}
	}
	return err
}

// Record enqueues one event. In a durable writer it returns only once the
// event has been written — or given up on — so that what was answered to a
// device is on disk before the answer goes out. It never waits longer than
// durableWait; the event then stays queued. When the queue is full the
// oldest event is dropped to make room (availability over completeness).
func (w *Writer[T]) Record(ev T) {
	if w.stamp != nil {
		ev = w.stamp(ev)
	}
	e := entry[T]{ev: ev}
	if w.durable {
		e.done = make(chan struct{})
	}
	w.push(e)
	if e.done == nil {
		return
	}
	select {
	case <-e.done:
	case <-time.After(w.durableWait):
		w.timedOuts.Add(1)
	}
}

func (w *Writer[T]) push(e entry[T]) {
	select {
	case w.ch <- e:
		return
	default:
	}
	// Full: make room by dropping the oldest, then try once more.
	select {
	case old := <-w.ch:
		w.dropped.Add(1)
		if old.done != nil {
			close(old.done)
		}
	default:
	}
	select {
	case w.ch <- e:
	default:
		w.dropped.Add(1)
		if e.done != nil {
			close(e.done)
		}
	}
}

// Stats returns the pending queue depth and total dropped events.
func (w *Writer[T]) Stats() (queued, dropped uint64) {
	return uint64(len(w.ch)), w.dropped.Load()
}

// Done is closed once Start has returned after flushing everything it was
// given.
func (w *Writer[T]) Done() <-chan struct{} { return w.done }

// TimedOut is how many events Record stopped waiting for: the disk took
// longer than durableWait to write them.
func (w *Writer[T]) TimedOut() uint64 { return w.timedOuts.Load() }
