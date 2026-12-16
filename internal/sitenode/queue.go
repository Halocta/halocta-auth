package sitenode

import (
	"context"
	"log/slog"
	"os"
	"time"

	"halocta/internal/acct"
	"halocta/internal/model"
	"halocta/internal/spool"
)

// The local queue: what a site node's service records its events on
// (docs/design-distributed.md, section 7).

// OpenQueue opens the local queue of one kind of event. A service records
// nothing without its queue, so one that cannot be opened ends the process.
func OpenQueue(ctx context.Context, dir, kind string, logger *slog.Logger) *spool.Spool {
	s, err := spool.Open(ctx, dir, kind)
	if err != nil {
		logger.Error("local event queue", "kind", kind, "err", err)
		os.Exit(1)
	}
	return s
}

// DurableWriter builds a writer over sink and runs it until ctx ends. The
// writer is durable: an event is on the local disk before the service is
// answered, so a crash cannot lose what was already said to a device. node
// and stamp are as for acct.NewWriter.
func DurableWriter[T any](ctx context.Context, sink acct.Sink[T], node string, stamp func(T) T, logger *slog.Logger) *acct.Writer[T] {
	w := acct.NewWriter[T](sink, node, stamp, logger, 0, 0, 0)
	w.MakeDurable()
	go w.Start(ctx)
	return w
}

// authSink spools authentication events, after showing each batch to mirror.
type authSink struct {
	sink   acct.Sink[model.AuthEvent]
	mirror func([]model.AuthEvent)
}

func (s authSink) Write(ctx context.Context, batch []model.AuthEvent) error {
	if s.mirror != nil {
		s.mirror(batch)
	}
	return s.sink.Write(ctx, batch)
}

// AuthSink spools authentication events on q. Each batch is shown to mirror
// first, which may be nil: a service hands it the forwarding to the site's
// own syslog collectors, so the site keeps its security monitoring while it
// is cut off from the management node.
func AuthSink(q *spool.Spool, mirror func([]model.AuthEvent)) acct.Sink[model.AuthEvent] {
	return authSink{sink: spool.NewAuthnSink(q), mirror: mirror}
}

// FlushWriters gives the writers time to flush what they hold, so a
// stopping service does not take the last events with it. They have already
// been told to stop: they run on the service's context.
func FlushWriters(logger *slog.Logger, writers ...interface{ Done() <-chan struct{} }) {
	const patience = 15 * time.Second
	deadline := time.After(patience)
	for _, w := range writers {
		if w == nil || isClosed(w.Done()) {
			continue
		}
		select {
		case <-w.Done():
		case <-deadline:
			logger.Error("a writer did not flush in time; its events may be lost", "waited", patience)
			return
		}
	}
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}
