// Package spool is the durable local queue a site node keeps for the
// events it produces, until the management node has acknowledged them
// (docs/design-distributed.md, section 7). Nothing is dropped by design:
// a protocol service appends its events here — on disk, fsync'd — before
// it considers them recorded, and only an acknowledged segment is removed.
package spool

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Record is one queued event with the node's sequence number for its kind
// — the shape the management node's ingest takes.
type Record struct {
	Seq   int64           `json:"seq"`
	Event json.RawMessage `json:"event"`
}

// Segment is one sealed, immutable file of the queue: the records with
// sequence numbers First..Last.
type Segment struct {
	First, Last int64
	Path        string
}

const (
	// activeName is the one file being written; it is sealed — renamed to
	// its range — before anything reads it, so a reader never sees a file
	// change under it.
	activeName = "open.jsonl"
	// maxBytes and maxAge bound a segment while events keep coming.
	maxBytes = int64(8 << 20)
	maxAge   = 3 * time.Second
	// idleAfter seals a segment when events stop, so a lone event does not
	// sit unwritten-to-disk-until-the-next-one.
	idleAfter = 2 * time.Second
	// markName holds a kind's newest sequence number so far. Segments are
	// deleted once the management node has acknowledged them, and an empty
	// queue would make the numbering start over at 1 — after which every
	// new event looks like one already received, and is silently dropped.
	markName = "seq"
	filePerm = 0o600
	dirPerm  = 0o700
)

// Spool appends records of one kind to the queue in dir. It holds the
// queue's lock for as long as it lives, so a second process trying to
// open the same queue fails instead of recovering — and renaming — a
// file the first one is still writing.
type Spool struct {
	dir         string
	lock        *os.File
	mu          sync.Mutex
	f           *os.File
	first, last int64 // sequence range of the active segment
	bytes       int64
	started     time.Time // when the active segment was started
	written     time.Time // when it was last appended to
	closed      bool
}

// KindDir is where a kind's queue lives under root.
func KindDir(root, kind string) string { return filepath.Join(root, kind) }

// Open recovers the queue of one kind under root and readies its active
// segment. A segment left active by a crash is completed first: what was
// fully written is sealed, a half-written last line is dropped — its
// record was never returned as recorded. The idle sealer runs until ctx
// ends.
func Open(ctx context.Context, root, kind string) (*Spool, error) {
	dir := KindDir(root, kind)
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, fmt.Errorf("spool: %s: %w", dir, err)
	}
	lock, err := lockQueue(dir)
	if err != nil {
		return nil, fmt.Errorf("spool: %s: %w", dir, err)
	}
	s := &Spool{dir: dir, lock: lock}
	// Whatever goes wrong from here, the lock must not be held.
	opened := false
	defer func() {
		if !opened {
			_ = s.Close()
		}
	}()
	// Where the numbering stood: as recorded, and as still on disk.
	mark, err := readMark(dir)
	if err != nil {
		return nil, err
	}
	top, err := highest(dir)
	if err != nil {
		return nil, err
	}
	next := max(mark, top) + 1
	// Complete what a crash left behind.
	if path := filepath.Join(dir, activeName); fileExists(path) {
		first, last, err := sealFile(path)
		if err != nil {
			return nil, err
		}
		if last >= first {
			next = last + 1
			if err := writeMark(dir, last); err != nil {
				return nil, err
			}
		}
	}
	s.first, s.last = next, next-1
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.openLocked(); err != nil {
		return nil, err
	}
	go s.sealWhenIdle(ctx)
	opened = true
	return s, nil
}

// sealWhenIdle seals the active segment once it has gone idleAfter without
// a write, so a lone event does not wait for the next one to be sent.
func (s *Spool) sealWhenIdle(ctx context.Context) {
	t := time.NewTicker(idleAfter / 2)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.mu.Lock()
			// An active segment with nothing in it goes too: one is opened
			// when the queue is, and it would otherwise sit there looking
			// like a segment waiting to be sent.
			idle := s.f != nil && time.Since(s.written) > idleAfter
			var err error
			if idle {
				err = s.sealLocked()
			}
			s.mu.Unlock()
			if err != nil {
				fmt.Fprintln(os.Stderr, "spool:", err)
			}
		}
	}
}

// Append writes events to the active segment in the order given, each on
// its own line, and fsyncs before returning: once Append has returned,
// the events are on disk. It returns their sequence numbers.
func (s *Spool) Append(events []json.RawMessage) (first, last int64, err error) {
	if len(events) == 0 {
		return 0, -1, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, -1, errors.New("spool: closed")
	}
	if s.f != nil && (s.bytes >= maxBytes || time.Since(s.started) > maxAge) {
		if err := s.sealLocked(); err != nil {
			return 0, -1, err
		}
	}
	if s.f == nil {
		if err := s.openLocked(); err != nil {
			return 0, -1, err
		}
	}
	w := bufio.NewWriter(s.f)
	first = s.last + 1
	for _, ev := range events {
		s.written = time.Now()
		s.last++
		line, err := json.Marshal(Record{Seq: s.last, Event: ev})
		if err != nil {
			return 0, -1, fmt.Errorf("spool: event %d: %w", s.last, err)
		}
		line = append(line, '\n')
		if _, err := w.Write(line); err != nil {
			return 0, -1, fmt.Errorf("spool: write: %w", err)
		}
		s.bytes += int64(len(line))
	}
	if err := w.Flush(); err != nil {
		return 0, -1, fmt.Errorf("spool: write: %w", err)
	}
	if err := s.f.Sync(); err != nil {
		return 0, -1, fmt.Errorf("spool: fsync: %w", err)
	}
	return first, s.last, nil
}

// Close seals the active segment and stops writing.
func (s *Spool) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if err := s.sealLocked(); err != nil {
		return err
	}
	s.lock.Close() // releases the queue's lock
	return nil
}

// Pending reports how many records of this kind wait on disk — sealed and
// active — and how many bytes they take.
func (s *Spool) Pending() (records, bytes int64) {
	s.mu.Lock()
	activeRecords, activeBytes := s.last-s.first+1, s.bytes
	s.mu.Unlock()
	if activeRecords < 0 {
		activeRecords, activeBytes = 0, 0
	}
	sealedRecords, sealedBytes, err := sealedStats(s.dir)
	if err != nil {
		return activeRecords, activeBytes
	}
	return activeRecords + sealedRecords, activeBytes + sealedBytes
}

// openLocked starts a fresh active segment.
func (s *Spool) openLocked() error {
	f, err := os.OpenFile(filepath.Join(s.dir, activeName), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, filePerm)
	if err != nil {
		return fmt.Errorf("spool: open %s: %w", activeName, err)
	}
	s.f, s.bytes, s.started, s.written = f, 0, time.Now(), time.Now()
	s.first = s.last + 1
	return nil
}

// sealLocked finishes the active segment: the file is already fsynced by
// Append; its name is changed to the range it holds so a reader takes it
// as whole.
func (s *Spool) sealLocked() error {
	if s.f == nil {
		return nil
	}
	first, last := s.first, s.last
	if last >= first {
		// The mark goes down before the segment can be seen: a forwarder
		// may take the segment away at once, and then the mark is the only
		// record of where the numbering stood. Should it fail, the active
		// segment is left as it is and sealed at the next try.
		if err := writeMark(s.dir, last); err != nil {
			return err
		}
	}
	f := s.f
	s.f = nil
	s.first, s.last, s.bytes = last+1, last, 0
	if err := f.Close(); err != nil {
		return fmt.Errorf("spool: close %s: %w", activeName, err)
	}
	path := filepath.Join(s.dir, activeName)
	if last < first {
		return os.Remove(path) // nothing was written to it
	}
	return os.Rename(path, filepath.Join(s.dir, name(first, last)))
}

// writeMark records n as the kind's newest sequence number, durably and
// never downwards.
func writeMark(dir string, n int64) error {
	if mark, err := readMark(dir); err == nil && mark >= n {
		return nil
	}
	tmp, path := filepath.Join(dir, markName+".tmp"), filepath.Join(dir, markName)
	if err := os.WriteFile(tmp, []byte(strconv.FormatInt(n, 10)+"\n"), filePerm); err != nil {
		return fmt.Errorf("spool: mark %s: %w", markName, err)
	}
	if err := syncFile(tmp); err != nil {
		return fmt.Errorf("spool: mark %s: %w", markName, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("spool: mark %s: %w", markName, err)
	}
	return syncDir(dir)
}

// readMark is the kind's newest sequence number as recorded; 0 when none.
func readMark(dir string) (int64, error) {
	data, err := os.ReadFile(filepath.Join(dir, markName))
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("spool: mark %s: %w", markName, err)
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("spool: mark %s: not a sequence number: %q", markName, data)
	}
	return n, nil
}

// sealFile completes a segment left active by a crash: a last line with
// no newline was cut off mid-write and is dropped. It returns the range
// that is complete, or last < first for none.
func sealFile(path string) (first, last int64, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, -1, fmt.Errorf("spool: read %s: %w", path, err)
	}
	complete := data
	if n := len(data); n > 0 && data[n-1] != '\n' {
		if cut := strings.LastIndexByte(string(data), '\n'); cut >= 0 {
			complete = data[:cut+1]
		} else {
			complete = nil
		}
	}
	recs, err := parse(complete)
	if err != nil {
		return 0, -1, err
	}
	dir := filepath.Dir(path)
	if len(recs) == 0 {
		return 0, -1, os.Remove(path)
	}
	if err := os.WriteFile(path, complete, filePerm); err != nil {
		return 0, -1, fmt.Errorf("spool: trim %s: %w", path, err)
	}
	first, last = recs[0].Seq, recs[len(recs)-1].Seq
	if err := os.Rename(path, filepath.Join(dir, name(first, last))); err != nil {
		return 0, -1, err
	}
	return first, last, syncDir(dir)
}

func name(first, last int64) string {
	return fmt.Sprintf("%012d-%012d.jsonl", first, last)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func parse(data []byte) ([]Record, error) {
	var out []Record
	for len(data) > 0 {
		i := strings.IndexByte(string(data), '\n')
		if i < 0 {
			return out, errors.New("spool: segment ends with a partial line")
		}
		var r Record
		if err := json.Unmarshal(data[:i], &r); err != nil {
			return out, fmt.Errorf("spool: record %d: %w", len(out)+1, err)
		}
		out = append(out, r)
		data = data[i+1:]
	}
	return out, nil
}

// syncFile flushes a file's contents to disk.
func syncFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// syncDir makes a rename or removal in dir survive a crash.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

type span struct{ first, last int64 }

func parseName(fname string) (span, bool) {
	base, ok := strings.CutSuffix(fname, ".jsonl")
	if !ok {
		return span{}, false
	}
	lo, hi, ok := strings.Cut(base, "-")
	if !ok {
		return span{}, false
	}
	first, err1 := strconv.ParseInt(lo, 10, 64)
	last, err2 := strconv.ParseInt(hi, 10, 64)
	return span{first, last}, err1 == nil && err2 == nil && first >= 1 && last >= first
}

// sealed lists a kind's sealed segments in sequence order.
func sealed(dir string) ([]Segment, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("spool: list %s: %w", dir, err)
	}
	var out []Segment
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if sp, ok := parseName(e.Name()); ok {
			out = append(out, Segment{First: sp.first, Last: sp.last, Path: filepath.Join(dir, e.Name())})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].First < out[j].First })
	return out, nil
}

// Segments lists the sealed segments of a kind under root, oldest first —
// what a forwarder sends, in that order. A kind that has no queue yet has
// none.
func Segments(root, kind string) ([]Segment, error) {
	dir := KindDir(root, kind)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return sealed(dir)
}

// Read returns a segment's records.
func Read(seg Segment) ([]Record, error) {
	data, err := os.ReadFile(seg.Path)
	if err != nil {
		return nil, err
	}
	return parse(data)
}

// Remove deletes a segment the management node has acknowledged.
func Remove(seg Segment) error {
	if err := os.Remove(seg.Path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(seg.Path))
}

func sealedStats(dir string) (records, bytes int64, err error) {
	segs, err := sealed(dir)
	if err != nil {
		return 0, 0, err
	}
	for _, s := range segs {
		records += s.Last - s.First + 1
		if info, err := os.Stat(s.Path); err == nil {
			bytes += info.Size()
		}
	}
	return records, bytes, nil
}

// PendingDir reports how many records of a kind wait under root, without
// a Spool — for a forwarder that only reads.
func PendingDir(root, kind string) (records, bytes int64, err error) {
	dir := KindDir(root, kind)
	if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
		return 0, 0, nil
	}
	records, bytes, err = sealedStats(dir)
	if err != nil {
		return 0, 0, err
	}
	// The active segment belongs to the writer; its records are not
	// deliverable yet, but they are waiting.
	if data, err := os.ReadFile(filepath.Join(dir, activeName)); err == nil {
		ended := 0
		for _, b := range data {
			if b == '\n' {
				ended++
			}
		}
		records += int64(ended)
		bytes += int64(len(data))
	}
	return records, bytes, nil
}

// highest is the newest sequence number on disk for the kind.
func highest(dir string) (int64, error) {
	segs, err := sealed(dir)
	if err != nil {
		return 0, err
	}
	var top int64
	for _, s := range segs {
		if s.Last > top {
			top = s.Last
		}
	}
	return top, nil
}
