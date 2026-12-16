package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sync"
	"testing"
	"time"

	"halocta/internal/devmgmt"
	"halocta/internal/model"
	"halocta/internal/store"
)

// fakeStore keeps devices, the policy and what the log said, in memory.
type fakeStore struct {
	mu       sync.Mutex
	devices  map[string]model.Device
	policy   *Policy
	activity map[string]store.KeyActivity
	now      func() time.Time
}

func newFake(devices ...model.Device) *fakeStore {
	f := &fakeStore{devices: map[string]model.Device{}, activity: map[string]store.KeyActivity{}, now: func() time.Time { return t0 }}
	for _, d := range devices {
		f.devices[d.Name] = d
	}
	return f
}

func (f *fakeStore) LoadConfig(context.Context) (model.Config, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	names := make([]string, 0, len(f.devices))
	for n := range f.devices {
		names = append(names, n)
	}
	slices.Sort(names)
	var cfg model.Config
	for _, n := range names {
		cfg.Devices = append(cfg.Devices, f.devices[n])
	}
	return cfg, 1, nil
}

func (f *fakeStore) GetSetting(_ context.Context, section string) (json.RawMessage, error) {
	if section != Section || f.policy == nil {
		return nil, store.ErrNotFound
	}
	return json.Marshal(f.policy)
}

func (f *fakeStore) PutSetting(_ context.Context, section string, v json.RawMessage) error {
	var p Policy
	if err := json.Unmarshal(v, &p); err != nil {
		return err
	}
	f.policy = &p
	return nil
}

func (f *fakeStore) Profile(_ context.Context, name string) (store.ManagementProfile, error) {
	if name != "ops" {
		return store.ManagementProfile{}, store.ErrNotFound
	}
	return store.ManagementProfile{Name: "ops", Username: "svc", Password: "pw"}, nil
}

func (f *fakeStore) KeyActivity(_ context.Context, since time.Time) (map[string]store.KeyActivity, error) {
	out := map[string]store.KeyActivity{}
	for ip, a := range f.activity {
		if a.LastCurrent.After(since) || a.LastPrevious.After(since) || len(a.Servers) > 0 {
			out[ip] = a
		}
	}
	return out, nil
}

func (f *fakeStore) RotateTacacsKey(_ context.Context, name, key string, until time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devices[name]
	if !ok || d.TacacsKey == "" {
		return store.ErrNotFound
	}
	d.TacacsKeyInfo = &model.KeyInfo{SetAt: f.now(), Rotation: &model.KeyRotation{Previous: d.TacacsKey, PreviousUntil: until}}
	d.TacacsKey = key
	f.devices[name] = d
	return nil
}

func (f *fakeStore) ClearTacacsPrevious(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devices[name]
	r := changeOf(d)
	if !ok || r == nil {
		return store.ErrNotFound
	}
	r.Previous, r.PreviousUntil = "", time.Time{}
	return nil
}

func (f *fakeStore) TacacsKeySeen(_ context.Context, name string, at time.Time) error {
	d := f.devices[name]
	r := changeOf(d)
	if r == nil {
		return store.ErrNotFound
	}
	if r.SwitchedAt.IsZero() {
		r.SwitchedAt = at
	}
	return nil
}

func (f *fakeStore) TacacsKeyDeployed(_ context.Context, name string, at time.Time, platform, hostKey string) error {
	d := f.devices[name]
	r := changeOf(d)
	if r == nil {
		return store.ErrNotFound
	}
	if r.SavedAt.IsZero() {
		r.SavedAt = at
	}
	r.Error, r.TriedAt = "", at
	d.Management.HostKey, d.Management.Platform = hostKey, platform
	return nil
}

func (f *fakeStore) SetDeviceServers(_ context.Context, name string, servers []model.DeviceServer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.devices[name]
	if !ok {
		return store.ErrNotFound
	}
	if d.Management == nil {
		d.Management = &model.DeviceManagement{}
	}
	d.Management.Servers = servers
	f.devices[name] = d
	return nil
}

func (f *fakeStore) TacacsKeyDeployFailed(_ context.Context, name string, at time.Time, reason string) error {
	r := f.devices[name].TacacsKeyInfo.Rotation
	if r == nil {
		r = &model.KeyRotation{}
		f.devices[name].TacacsKeyInfo.Rotation = r
	}
	r.Error, r.TriedAt, r.Attempts = reason, at, r.Attempts+1
	return nil
}

// thePlatform is the address the devices of the tests have for the
// platform, where they have one.
const thePlatform = "198.51.100.7"

// fakeChange stands in for logging in to devices: it has the TACACS+
// servers each device is configured with — the platform's one, unless
// said — notes which of them the key was written into, and fails where
// told to.
type fakeChange struct {
	servers map[string][]string // device address → its servers, in its order
	calls   map[string][]string // device address → the keys written into it
	written map[string]bool     // server address → whether the key went into it
	fail    map[string]error    // device address → why writing it fails
}

func (c *fakeChange) change(_ context.Context, t devmgmt.Target, _ devmgmt.Platform, ours devmgmt.Ours, key string) (devmgmt.Report, error) {
	if err := c.fail[t.Address]; err != nil {
		return devmgmt.Report{}, err
	}
	found := c.servers[t.Address]
	if len(found) == 0 {
		found = []string{thePlatform}
	}
	var rep devmgmt.Report
	rep.Platform, rep.HostKey = devmgmt.IOS, "ssh-rsa AAAA"
	for _, a := range found {
		mine := ours(found, a)
		rep.Servers = append(rep.Servers, devmgmt.Server{Address: a, Ours: mine})
		if mine {
			rep.Entries++
			if c.written == nil {
				c.written = map[string]bool{}
			}
			c.written[a] = true
		}
	}
	if rep.Entries == 0 {
		return rep, devmgmt.ErrNoEntry
	}
	if c.calls == nil {
		c.calls = map[string][]string{}
	}
	c.calls[t.Address] = append(c.calls[t.Address], key)
	rep.Saved, rep.Probed = true, true
	return rep, nil
}

func rotator(f *fakeStore, c *fakeChange) *Rotator {
	r := New(f, slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.Change = c.change
	r.Now = func() time.Time { return f.now() } // the test's clock, as it moves
	return r
}

// at has the store's clock say it is then.
func (f *fakeStore) at(when time.Time) { f.now = func() time.Time { return when } }

func (f *fakeStore) device(name string) model.Device { return f.devices[name] }

var on = Policy{Enabled: true, AutoRotate: true, EveryDays: 90, OverlapDays: 14, RetryHours: 24, Batch: 5}

func enable(t *testing.T, f *fakeStore, p Policy) {
	t.Helper()
	f.policy = &p
}

// TestRunLifecycle: a due key is replaced and, where the platform can log
// in, written into the device then and there; the change is closed in the
// next pass, once the device is on record with the new key. A device the
// platform cannot log in to is left to a person, and closed once it is
// seen with the new key and the overlap has given them time to save it.
func TestRunLifecycle(t *testing.T) {
	f := newFake(
		keyed("auto", "10.0.0.1", t0.Add(-100*day), true),
		keyed("hand", "10.0.0.2", t0.Add(-99*day), false),
		keyed("fresh", "10.0.0.3", t0.Add(-10*day), true),
	)
	enable(t, f, on)
	f.activity["10.0.0.1"] = store.KeyActivity{Servers: []string{"198.51.100.7"}, LastCurrent: t0.Add(-time.Hour)}
	c := &fakeChange{}
	r := rotator(f, c)

	done, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(done.Started, []string{"auto", "hand"}) || !slices.Equal(done.Written, []string{"auto"}) || len(done.Ended) != 0 {
		t.Errorf("first run = %+v", done)
	}
	auto := f.device("auto")
	if changeOf(auto) == nil || changeOf(auto).Previous != "key-of-auto" || !auto.TacacsKeyInfo.SetAt.Equal(t0) {
		t.Errorf("auto's key was not replaced with the old one kept beside it: %+v", auto.TacacsKeyInfo)
	}
	// Written with its new key, into the entry for the address it uses,
	// with the account of its profile — and that address, as it was read
	// off the device, is kept with the device.
	if got := c.calls["10.0.0.1"]; len(got) != 1 || got[0] != auto.TacacsKey || !c.written[thePlatform] {
		t.Errorf("written into auto: %v, into the platform's entry %v", got, c.written[thePlatform])
	}
	if got := auto.Management.Servers; len(got) != 1 || got[0].Address != thePlatform || !got[0].Ours || got[0].Marked {
		t.Errorf("auto's servers = %+v, want the platform's address as read and recognized", got)
	}
	// The probe had it send a login: seen with the new key, and saved.
	if s := r.status(t, "auto"); s.State != Rotating || s.SwitchedAt.IsZero() || s.SavedAt.IsZero() {
		t.Errorf("auto after the first run = %+v", s)
	}
	if s := r.status(t, "hand"); s.State != Rotating || !s.Hand || s.PreviousUntil != (time.Time{}) {
		t.Errorf("hand after the first run = %+v, want a change for a person to finish, with no end set", s)
	}
	if s := r.status(t, "fresh"); s.State != Fresh {
		t.Errorf("fresh = %s", s.State)
	}

	// The next pass closes what the device has moved over for.
	done, err = r.Run(context.Background())
	if err != nil || !slices.Equal(done.Ended, []string{"auto"}) || len(done.Started) != 0 || len(done.Written) != 0 {
		t.Fatalf("second run = %+v err = %v", done, err)
	}
	if s := r.status(t, "auto"); s.State != Fresh || s.PreviousHeld || len(c.calls["10.0.0.1"]) != 1 {
		t.Errorf("auto once closed = %+v, written %d times", s, len(c.calls["10.0.0.1"]))
	}

	// hand is seen with its new key five days in: still a person's to
	// save, so left open until the overlap is over.
	f.activity["10.0.0.2"] = store.KeyActivity{LastCurrent: t0.Add(5 * day)}
	f.at(t0.Add(5 * day))
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := r.status(t, "hand"); s.State != Rotating || !s.SwitchedAt.Equal(t0.Add(5*day)) || s.Hand {
		t.Errorf("hand once seen = %+v", s)
	}
	f.at(t0.Add(14 * day))
	done, _ = r.Run(context.Background())
	if !slices.Equal(done.Ended, []string{"hand"}) {
		t.Errorf("at the end of the overlap = %+v, want hand's change closed", done)
	}
}

// TestRunFailedTry: a device that refuses the account is not tried again
// at once — five refusals lock it — but after the retry interval; and
// then written, and closed.
func TestRunFailedTry(t *testing.T) {
	f := newFake(keyed("sw", "10.0.0.1", t0.Add(-100*day), true))
	enable(t, f, on)
	f.activity["10.0.0.1"] = store.KeyActivity{Servers: []string{"198.51.100.7"}}
	c := &fakeChange{fail: map[string]error{"10.0.0.1": devmgmt.ErrLogin}}
	r := rotator(f, c)

	done, err := r.Run(context.Background())
	if err != nil || !slices.Equal(done.Started, []string{"sw"}) || done.Failed["sw"] == "" {
		t.Fatalf("first run = %+v err = %v", done, err)
	}
	if s := r.status(t, "sw"); s.State != Failed || s.Attempts != 1 || !s.NextTry.Equal(t0.Add(24*time.Hour)) {
		t.Errorf("after a refused account = %+v", s)
	}
	if kind, _ := Why(done.Failed["sw"]); kind != WhyLogin {
		t.Errorf("kept as %q, want %q", kind, WhyLogin)
	}
	// An hour later: not tried.
	for i := 1; i < 6; i++ {
		f.at(t0.Add(time.Duration(i) * time.Hour))
		done, _ := r.Run(context.Background())
		if len(done.Written) != 0 || done.Failed != nil {
			t.Fatalf("%d hours on = %+v: the account was tried again", i, done)
		}
	}
	if s := r.status(t, "sw"); s.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", s.Attempts)
	}
	// A day later: tried, and this time it works.
	f.at(t0.Add(25 * time.Hour))
	delete(c.fail, "10.0.0.1")
	done, _ = r.Run(context.Background())
	if !slices.Equal(done.Written, []string{"sw"}) {
		t.Fatalf("a day later = %+v, want sw written", done)
	}
	done, _ = r.Run(context.Background())
	if !slices.Equal(done.Ended, []string{"sw"}) {
		t.Errorf("after that = %+v, want sw's change closed", done)
	}
}

// TestRunBatch: a run starts at most the batch, the oldest keys first;
// the rest in the next run.
func TestRunBatch(t *testing.T) {
	var devices []model.Device
	for i := range 7 {
		devices = append(devices, keyed(fmt.Sprintf("sw%d", i), fmt.Sprintf("10.0.0.%d", i+1), t0.Add(-time.Duration(100+i)*day), false))
	}
	f := newFake(devices...)
	enable(t, f, on)
	r := rotator(f, &fakeChange{})
	done, err := r.Run(context.Background())
	// sw6 is the oldest key, sw0 the newest.
	if err != nil || !slices.Equal(done.Started, []string{"sw6", "sw5", "sw4", "sw3", "sw2"}) {
		t.Fatalf("first run = %+v err = %v", done, err)
	}
	done, err = r.Run(context.Background())
	if err != nil || !slices.Equal(done.Started, []string{"sw1", "sw0"}) {
		t.Errorf("second run = %+v err = %v", done, err)
	}
}

// TestRunOff: switched off, a run does nothing at all — and what a run
// would have done is refused on request.
func TestRunOff(t *testing.T) {
	f := newFake(keyed("sw", "10.0.0.1", t0.Add(-100*day), true))
	c := &fakeChange{}
	r := rotator(f, c)
	done, err := r.Run(context.Background())
	if err != nil || !done.Off || len(done.Started) != 0 || len(c.calls) != 0 {
		t.Errorf("off: run = %+v err = %v calls = %v", done, err, c.calls)
	}
	if _, err := r.RotateNow(context.Background(), "sw"); !errors.Is(err, ErrOff) {
		t.Errorf("off: rotate now = %v, want ErrOff", err)
	}
	if _, err := r.DeployNow(context.Background(), "sw"); !errors.Is(err, ErrOff) {
		t.Errorf("off: deploy now = %v, want ErrOff", err)
	}
}

// TestExpiring: under the policy that expires the old key, a device not
// moved over by the end of the overlap loses it — the change is closed
// without the device, and the device is flagged as stranded; the key is
// then replaced again once the retry interval has passed.
func TestExpiring(t *testing.T) {
	f := newFake(keyed("sw", "10.0.0.1", t0.Add(-100*day), true))
	expiring := on
	expiring.ExpirePrevious = true
	enable(t, f, expiring)
	f.activity["10.0.0.1"] = store.KeyActivity{Servers: []string{"198.51.100.7"}}
	c := &fakeChange{fail: map[string]error{"10.0.0.1": errors.New("devmgmt: could not reach 10.0.0.1: timeout")}}
	r := rotator(f, c)
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := r.status(t, "sw"); !s.PreviousUntil.Equal(t0.Add(14 * day)) {
		t.Fatalf("the old key has no end set: %+v", s)
	}
	// The end of the overlap: closed, the device still on the old key —
	// and at once a new key replaces the one it never took, its last try
	// being long ago. It cannot be reached this time either.
	f.at(t0.Add(14 * day))
	done, _ := r.Run(context.Background())
	if !slices.Equal(done.Ended, []string{"sw"}) || !slices.Equal(done.Started, []string{"sw"}) {
		t.Fatalf("at the end of the overlap = %+v, want sw's change closed and a new one started", done)
	}
	if s := r.status(t, "sw"); s.State != Failed || !s.PreviousUntil.Equal(t0.Add(28*day)) {
		t.Errorf("after the old key expired = %+v, want a new change, failing, with an end", s)
	}
	// Written after the retry interval.
	f.at(t0.Add(14*day + 25*time.Hour))
	delete(c.fail, "10.0.0.1")
	done, _ = r.Run(context.Background())
	if len(done.Started) != 0 || !slices.Equal(done.Written, []string{"sw"}) {
		t.Errorf("a retry later = %+v, want sw written and nothing started", done)
	}
}

// TestStrandedByHand: a change an administrator ends while the device is
// still on the old key — and nobody wrote the new one in — leaves the
// device stranded, and it is said out loud; the next run gives it a new
// key.
func TestStrandedByHand(t *testing.T) {
	f := newFake(keyed("sw", "10.0.0.1", t0, true))
	enable(t, f, on)
	f.activity["10.0.0.1"] = store.KeyActivity{Servers: []string{"198.51.100.7"}}
	c := &fakeChange{}
	r := rotator(f, c)
	if _, err := r.RotateNow(context.Background(), "sw"); err != nil {
		t.Fatal(err)
	}
	// Written, saved, probed: closed at once, and nothing is wrong.
	if s := r.status(t, "sw"); s.State != Fresh {
		t.Fatalf("after a change that went well = %+v", s)
	}
	// A second change the device is not given: the platform cannot reach
	// it, and the administrator ends the old key anyway.
	now := t0.Add(time.Hour)
	f.at(now)
	c.fail = map[string]error{"10.0.0.1": devmgmt.ErrNoEntry}
	if _, err := r.RotateNow(context.Background(), "sw"); err != nil {
		t.Fatal(err)
	}
	if err := r.EndNow(context.Background(), "sw"); err != nil {
		t.Fatal(err)
	}
	if s := r.status(t, "sw"); s.State != Stranded || !s.Attention {
		t.Fatalf("ended with the device never given the key = %+v, want stranded", s)
	}
}

// TestServersMarked: a device with more than one server, and nothing to
// say which are the platform's, is not written into — both are kept with
// it, for an administrator to mark — and once one is marked it is, into
// that one alone. The mark stands over what a reading finds out.
func TestServersMarked(t *testing.T) {
	f := newFake(keyed("sw", "10.0.0.1", t0.Add(-100*day), true))
	enable(t, f, on)
	legacy, backup := "10.9.9.9", "10.9.9.8"
	c := &fakeChange{servers: map[string][]string{"10.0.0.1": {legacy, backup}}}
	r := rotator(f, c)
	done, err := r.Run(context.Background())
	if err != nil || len(c.calls) != 0 {
		t.Fatalf("run = %+v err = %v calls = %v", done, err, c.calls)
	}
	kind, detail := Why(done.Failed["sw"])
	if kind != WhyAddress || detail != legacy+", "+backup {
		t.Errorf("kept as %q %q, want %q and both addresses", kind, detail, WhyAddress)
	}
	kept := f.device("sw").Management.Servers
	if len(kept) != 2 || kept[0].Address != legacy || kept[0].Ours || kept[1].Address != backup || kept[1].Ours {
		t.Fatalf("the servers read off the device = %+v, want both, neither the platform's", kept)
	}

	// Marked, in time for the next try: written into that one alone, and
	// the mark is still there after the reading. (The other needs no word:
	// it is left as found.)
	stated := Stated(kept, []model.DeviceServer{{Address: backup, Ours: true}})
	if err := f.SetDeviceServers(context.Background(), "sw", stated); err != nil {
		t.Fatal(err)
	}
	f.at(t0.Add(25 * time.Hour))
	done, err = r.Run(context.Background())
	if err != nil || !slices.Equal(done.Written, []string{"sw"}) {
		t.Fatalf("a day later = %+v err = %v, want sw written", done, err)
	}
	if c.written[legacy] || !c.written[backup] {
		t.Errorf("written into %v: the legacy server was touched, or the marked one was not", c.written)
	}
	kept = f.device("sw").Management.Servers
	if len(kept) != 2 || kept[0].Ours || !kept[1].Marked || !kept[1].Ours {
		t.Errorf("after the reading = %+v, want the administrator's word to stand", kept)
	}
}

// TestServersLearned: what the devices send to the platform says which of
// a device's servers are the platform's — this device's own sending, and
// any device's; an administrator's word stands over it, both ways.
func TestServersLearned(t *testing.T) {
	f := newFake(keyed("sw", "10.0.0.1", t0.Add(-100*day), true))
	enable(t, f, on)
	primary, backup := thePlatform, "10.9.9.8"
	c := &fakeChange{servers: map[string][]string{"10.0.0.1": {primary, backup, "10.9.9.9"}}}
	r := rotator(f, c)
	// This device sent to the primary, another to the backup: both are the
	// platform's. The third is nobody's.
	f.activity["10.0.0.1"] = store.KeyActivity{Servers: []string{primary}}
	f.activity["10.0.0.2"] = store.KeyActivity{Servers: []string{backup}}
	done, err := r.Run(context.Background())
	if err != nil || !slices.Equal(done.Written, []string{"sw"}) {
		t.Fatalf("run = %+v err = %v", done, err)
	}
	if !c.written[primary] || !c.written[backup] || c.written["10.9.9.9"] {
		t.Errorf("written into %v, want the primary and the backup alone", c.written)
	}
	// An administrator says the backup is not the platform's after all:
	// the word stands, though devices send to it.
	other := keyed("other", "10.0.0.3", t0.Add(-100*day), true)
	other.Management.Servers = Stated(nil, []model.DeviceServer{{Address: backup, Ours: false}})
	f.devices["other"] = other
	c.servers["10.0.0.3"] = []string{primary, backup, "10.9.9.9"}
	c.written = nil
	done, err = r.Run(context.Background())
	if err != nil || !slices.Equal(done.Started, []string{"other"}) || !slices.Equal(done.Written, []string{"other"}) {
		t.Fatalf("another device = %+v err = %v", done, err)
	}
	if !c.written[primary] || c.written[backup] || c.written["10.9.9.9"] {
		t.Errorf("written into %v, want the primary alone once the backup was marked off", c.written)
	}
}

// TestOnRequest: an administrator may replace a key at once — due or not
// — and it is written at once where the platform can log in, which with
// a device that can be made to send a login closes the change then and
// there. Not twice while a change is under way.
func TestOnRequest(t *testing.T) {
	f := newFake(keyed("sw", "10.0.0.1", t0.Add(-time.Hour), true), keyed("hand", "10.0.0.2", t0, false))
	enable(t, f, on)
	f.activity["10.0.0.1"] = store.KeyActivity{Servers: []string{"198.51.100.7"}}
	c := &fakeChange{}
	r := rotator(f, c)
	s, err := r.RotateNow(context.Background(), "sw")
	if err != nil || s.State != Fresh || s.PreviousHeld || s.SavedAt.IsZero() || len(c.calls["10.0.0.1"]) != 1 {
		t.Fatalf("rotate now = %+v err = %v calls = %v", s, err, c.calls)
	}
	if _, err := r.RotateNow(context.Background(), "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("no such device = %v, want not found", err)
	}
	if _, err := r.DeployNow(context.Background(), "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("deploy a device there is not = %v", err)
	}
	if _, err := r.DeployNow(context.Background(), "sw"); !errors.Is(err, ErrOpen) {
		t.Errorf("deploy with no change under way = %v, want ErrOpen", err)
	}

	// One a person has to write stays under way, and is not started again.
	if s, err := r.RotateNow(context.Background(), "hand"); err != nil || s.State != Rotating || !s.Hand {
		t.Fatalf("rotate now, by hand = %+v err = %v", s, err)
	}
	if _, err := r.RotateNow(context.Background(), "hand"); !errors.Is(err, ErrOpen) {
		t.Errorf("again while under way = %v, want ErrOpen", err)
	}
	if _, err := r.DeployNow(context.Background(), "hand"); err != nil || len(c.calls) != 1 {
		t.Errorf("deploy now a device the platform cannot log in to = %v calls = %v", err, c.calls)
	}
	// The administrator says the device is over: the old key is dropped.
	if err := r.EndNow(context.Background(), "hand"); err != nil {
		t.Errorf("end now = %v", err)
	}
	if s := r.status(t, "hand"); s.PreviousHeld {
		t.Errorf("the old key is still held after it was ended: %+v", s)
	}
}

// TestNoKey: a device with no key of its own has nothing to rotate.
func TestNoKey(t *testing.T) {
	f := newFake(model.Device{Name: "range", IP: "10.0.0.0/24", Management: &model.DeviceManagement{Profile: "ops"}})
	enable(t, f, on)
	r := rotator(f, &fakeChange{})
	if _, err := r.RotateNow(context.Background(), "range"); !errors.Is(err, ErrNoKey) {
		t.Errorf("rotate a range = %v, want ErrNoKey", err)
	}
	if s := r.status(t, "range"); s.State != NoKey || s.Managed {
		t.Errorf("a range = %+v", s)
	}
}

func (r *Rotator) status(t *testing.T, name string) Status {
	t.Helper()
	s, err := r.Status(context.Background(), name)
	if err != nil {
		t.Fatalf("status of %s: %v", name, err)
	}
	return s
}
