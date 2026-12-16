package spool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func openSpool(t *testing.T, ctx context.Context, kind string) (*Spool, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "spool")
	s, err := Open(ctx, dir, kind)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, dir
}

// eventually polls until cond holds or the time is up.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func events(n int, fill int) []json.RawMessage {
	out := make([]json.RawMessage, n)
	for i := range out {
		b, _ := json.Marshal(map[string]any{"n": i, "pad": strings.Repeat("x", fill)})
		out[i] = b
	}
	return out
}

func segmentsOf(t *testing.T, dir, kind string) []Segment {
	t.Helper()
	segs, err := Segments(dir, kind)
	if err != nil {
		t.Fatal(err)
	}
	return segs
}

// TestAppendSealRead: events are numbered from 1 in the order appended; a
// segment is sealed when it goes quiet and on Close; what is read back is
// what was appended.
func TestAppendSealRead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, dir := openSpool(t, ctx, "authn")

	first, last, err := s.Append(events(2, 0))
	if err != nil || first != 1 || last != 2 {
		t.Fatalf("append = %d-%d err = %v, want 1-2", first, last, err)
	}
	// The active segment is the writer's; nothing is readable yet.
	if segs := segmentsOf(t, dir, "authn"); len(segs) != 0 {
		t.Fatalf("a segment is readable while still being written: %+v", segs)
	}
	// Once it goes quiet it is sealed on its own.
	eventually(t, "the idle seal", func() bool {
		return len(segmentsOf(t, dir, "authn")) == 1
	})
	seg := segmentsOf(t, dir, "authn")[0]
	if seg.First != 1 || seg.Last != 2 {
		t.Fatalf("sealed range = %d-%d, want 1-2", seg.First, seg.Last)
	}
	recs, err := Read(seg)
	if err != nil || len(recs) != 2 || recs[0].Seq != 1 || recs[1].Seq != 2 {
		t.Fatalf("read back = %+v err = %v", recs, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(recs[1].Event, &payload); err != nil || payload["n"] != float64(1) {
		t.Errorf("event payload = %v err = %v", payload, err)
	}

	if first, last, err := s.Append(events(1, 0)); err != nil || first != 3 || last != 3 {
		t.Fatalf("append after a seal = %d-%d err = %v, want 3-3", first, last, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	segs := segmentsOf(t, dir, "authn")
	if len(segs) != 2 || segs[1].First != 3 || segs[1].Last != 3 {
		t.Fatalf("Close did not seal the active segment: %+v", segs)
	}
	if _, _, err := s.Append(events(1, 0)); err == nil {
		t.Error("appending after Close was accepted")
	}
}

// TestCrashRecovery: a process that died mid-line leaves the active file
// with complete records and half of one more. The complete records are
// kept and sealed; the half one is dropped; numbering carries on from the
// last complete record.
func TestCrashRecovery(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := filepath.Join(t.TempDir(), "spool", "authn")
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		t.Fatal(err)
	}
	crashed := `{"seq":1,"event":{"n":0}}` + "\n" +
		`{"seq":2,"event":{"n":1}}` + "\n" +
		`{"seq":3,"event":{"n":2` // cut off mid-write
	if err := os.WriteFile(filepath.Join(dir, activeName), []byte(crashed), filePerm); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, filepath.Dir(dir), "authn")
	if err != nil {
		t.Fatalf("open after a crash: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	segs := segmentsOf(t, filepath.Dir(dir), "authn")
	if len(segs) != 1 || segs[0].First != 1 || segs[0].Last != 2 {
		t.Fatalf("after recovery = %+v, want one segment 1-2", segs)
	}
	// The writer opens a fresh active file at once; it must be empty —
	// nothing of the crashed file may be left in it.
	if info, err := os.Stat(filepath.Join(dir, activeName)); err != nil || info.Size() != 0 {
		t.Errorf("the active file after recovery: size %v err = %v, want empty", info, err)
	}
	first, last, err := s.Append(events(1, 0))
	if err != nil || first != 3 || last != 3 {
		t.Fatalf("the record after a crash = %d-%d err = %v, want 3-3", first, last, err)
	}
}

// TestSequenceContinues: a restart goes on numbering where the queue
// stopped, so the management node never sees a number twice.
func TestSequenceContinues(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := filepath.Join(t.TempDir(), "spool")

	s1, err := Open(ctx, root, "acct")
	if err != nil {
		t.Fatal(err)
	}
	if _, last, err := s1.Append(events(3, 0)); err != nil || last != 3 {
		t.Fatalf("first run: last = %d err = %v", last, err)
	}
	s1.Close()

	s2, err := Open(ctx, root, "acct")
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	first, last, err := s2.Append(events(2, 0))
	if err != nil || first != 4 || last != 5 {
		t.Fatalf("after a restart: %d-%d err = %v, want 4-5", first, last, err)
	}
	if recs, bytes := s2.Pending(); recs != 5 || bytes == 0 {
		t.Errorf("pending = %d records, %d bytes; want 5 records", recs, bytes)
	}
}

// TestSequenceContinuesOnEmptyQueue: in normal operation the queue is
// empty whenever the writer restarts — everything was acknowledged and
// taken away. The numbering must go on all the same: a number used before
// makes a new event look like one already received, and it is dropped
// without a trace. This is how a site node restarted by its agent lost
// every event it produced afterwards.
func TestSequenceContinuesOnEmptyQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := filepath.Join(t.TempDir(), "spool")
	one := events(1, 0)

	// A first run: 1 and 2, then a clean stop.
	s, err := Open(ctx, root, "acct")
	if err != nil {
		t.Fatal(err)
	}
	if _, last, err := s.Append(events(2, 0)); err != nil || last != 2 {
		t.Fatalf("first run: last = %d err = %v", last, err)
	}
	s.Close()
	// The forwarder acknowledges and removes the segment: nothing is left.
	for _, seg := range segmentsOf(t, filepath.Dir(s.dir), "acct") {
		if err := Remove(seg); err != nil {
			t.Fatal(err)
		}
	}
	if segs, _ := Segments(root, "acct"); len(segs) != 0 {
		t.Fatalf("segments left: %+v", segs)
	}

	// The writer starts again on the empty queue.
	s, err = Open(ctx, root, "acct")
	if err != nil {
		t.Fatal(err)
	}
	if first, last, err := s.Append(one); err != nil || first != 3 || last != 3 {
		t.Fatalf("on an empty queue: %d-%d err = %v, want 3-3", first, last, err)
	}
	s.Close()
	for _, seg := range segmentsOf(t, filepath.Dir(s.dir), "acct") {
		if err := Remove(seg); err != nil {
			t.Fatal(err)
		}
	}

	// A crash after 4 was written, before anything was taken: the next run
	// recovers 4 and goes on after it.
	s, err = Open(ctx, root, "acct")
	if err != nil {
		t.Fatal(err)
	}
	if _, last, err := s.Append(one); err != nil || last != 4 {
		t.Fatalf("third run: last = %d err = %v", last, err)
	}
	_ = s.lock.Close() // the process is gone; its file is not
	for _, seg := range segmentsOf(t, filepath.Dir(s.dir), "acct") {
		if err := Remove(seg); err != nil {
			t.Fatal(err)
		}
	}
	s, err = Open(ctx, root, "acct")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if first, last, err := s.Append(one); err != nil || first != 5 || last != 5 {
		t.Fatalf("after a crash on an empty queue: %d-%d err = %v, want 5-5", first, last, err)
	}
}

// TestRotates: a segment is sealed by size as well as by quiet, and the
// segments together hold every record exactly once, in order.
func TestRotates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, dir := openSpool(t, ctx, "acct")

	// 10,000 records of about 1.2 KB: some 12 MB, past one 8 MB segment.
	// Few, large batches: an fsync costs tens of milliseconds here.
	const batches, perBatch, fill = 40, 250, 1200
	for b := 0; b < batches; b++ {
		if _, _, err := s.Append(events(perBatch, fill)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	segs := segmentsOf(t, dir, "acct")
	if len(segs) < 2 {
		t.Fatalf("%d segments for %d records of %d bytes; expected rotation by size", len(segs), batches*perBatch, fill)
	}
	want := int64(1)
	for _, seg := range segs {
		if seg.First != want {
			t.Fatalf("segment %d-%d does not continue from %d", seg.First, seg.Last, want)
		}
		recs, err := Read(seg)
		if err != nil || int64(len(recs)) != seg.Last-seg.First+1 {
			t.Fatalf("segment %d-%d reads back as %d records err = %v", seg.First, seg.Last, len(recs), err)
		}
		for i, r := range recs {
			if r.Seq != seg.First+int64(i) {
				t.Fatalf("record %d is out of place in segment %d-%d", r.Seq, seg.First, seg.Last)
			}
		}
		want = seg.Last + 1
	}
	if want-1 != batches*perBatch {
		t.Fatalf("the queue holds %d records, want %d", want-1, batches*perBatch)
	}

	// Removing an acknowledged segment takes exactly that one away.
	if err := Remove(segs[0]); err != nil {
		t.Fatal(err)
	}
	rest := segmentsOf(t, dir, "acct")
	if len(rest) != len(segs)-1 || rest[0].First != segs[1].First {
		t.Fatalf("after removing the first segment: %+v", rest)
	}
	if recs, _, err := PendingDir(dir, "acct"); err != nil || recs != want-1-segs[0].Last {
		t.Errorf("pending after removal = %d err = %v, want %d", recs, err, want-1-segs[0].Last)
	}
}

// TestKindsAreIndependent: each kind numbers its own queue.
func TestKindsAreIndependent(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := filepath.Join(t.TempDir(), "spool")
	a, _ := Open(ctx, root, "acct")
	defer a.Close()
	z, _ := Open(ctx, root, "authz")
	defer z.Close()
	if _, la, _ := a.Append(events(2, 0)); la != 2 {
		t.Errorf("acct last = %d, want 2", la)
	}
	if first, lz, _ := z.Append(events(1, 0)); first != 1 || lz != 1 {
		t.Errorf("authz = %d-%d, want 1-1", first, lz)
	}
}

// TestOneWriterPerQueue: a second process — here a second Spool in the
// same process, since the lock is per open file — cannot open a queue
// that is being written. Without the lock it would "recover" the file
// the first writer is using and rename it from under it.
func TestOneWriterPerQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	root := filepath.Join(t.TempDir(), "spool")
	first, err := Open(ctx, root, "authn")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := first.Append(events(2, 0)); err != nil {
		t.Fatal(err)
	}
	if second, err := Open(ctx, root, "authn"); err == nil {
		second.Close()
		t.Fatal("a second writer was allowed into the queue")
	}
	// The first writer is unaffected and goes on.
	if _, last, err := first.Append(events(1, 0)); err != nil || last != 3 {
		t.Fatalf("the first writer after the refusal: last = %d err = %v, want 3", last, err)
	}
	first.Close()
	// Once it is closed the queue can be opened again, and continues the
	// numbering.
	third, err := Open(ctx, root, "authn")
	if err != nil {
		t.Fatalf("open after the writer closed: %v", err)
	}
	defer third.Close()
	if first, _, err := third.Append(events(1, 0)); err != nil || first != 4 {
		t.Fatalf("after reopening: first = %d err = %v, want 4", first, err)
	}
}
