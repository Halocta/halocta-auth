package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"halocta/internal/devmgmt"
	"halocta/internal/model"
	"halocta/internal/store"
)

// Section is the settings section the policy is kept in.
const Section = "compliance"

// Why a key was not written into a device: the first word of what is
// kept, for an interface to word it in its own language; a colon and the
// particulars follow it.
const (
	WhyLogin        = "login"        // the device refused the account
	WhyHostKey      = "hostkey"      // the device's SSH host key is not the one accepted
	WhyRejected     = "rejected"     // the device refused a command
	WhyNoEntry      = "noentry"      // the device has no TACACS+ server configured
	WhyUncommitted  = "uncommitted"  // someone else's changes are waiting on the device
	WhyNotCommitted = "notcommitted" // in the device's candidate configuration only: not in effect
	WhyNotSaved     = "notsaved"     // in effect, but not saved: the old key again after a restart
	WhyAddress      = "address"      // none of the device's servers is known to be the platform's: mark them on the device
	WhyProfile      = "profile"      // there is no such management profile
	WhyReached      = "unreachable"  // the device could not be reached
	WhyAsked        = "asked"        // the device asked something that was not expected
)

// Why splits what is kept about a failure into its kind and its
// particulars.
func Why(reason string) (kind, detail string) {
	if i := strings.Index(reason, ": "); i >= 0 {
		return reason[:i], strings.TrimPrefix(reason[i+2:], "devmgmt: ")
	}
	return reason, ""
}

var (
	// ErrOff: the module is switched off.
	ErrOff = errors.New("compliance: the module is switched off")
	// ErrNoKey: the device has no key of its own to change.
	ErrNoKey = errors.New("compliance: the device has no key of its own")
	// ErrOpen: a change of key is already under way for the device.
	ErrOpen = errors.New("compliance: a change of key is already under way for this device")
	// ErrNotManaged: the platform has no way to log in to the device.
	ErrNotManaged = errors.New("compliance: the platform cannot log in to this device")
)

// Store is what the rotator reads and writes.
type Store interface {
	LoadConfig(ctx context.Context) (model.Config, int64, error)
	GetSetting(ctx context.Context, section string) (json.RawMessage, error)
	PutSetting(ctx context.Context, section string, v json.RawMessage) error
	Profile(ctx context.Context, name string) (store.ManagementProfile, error)
	KeyActivity(ctx context.Context, since time.Time) (map[string]store.KeyActivity, error)
	RotateTacacsKey(ctx context.Context, name, key string, until time.Time) error
	ClearTacacsPrevious(ctx context.Context, name string) error
	TacacsKeySeen(ctx context.Context, name string, at time.Time) error
	TacacsKeyDeployed(ctx context.Context, name string, at time.Time, platform, hostKey string) error
	TacacsKeyDeployFailed(ctx context.Context, name string, at time.Time, reason string) error
	SetDeviceServers(ctx context.Context, name string, servers []model.DeviceServer) error
}

// ChangeFunc writes a key into a device: devmgmt.ChangeKey, or a stand-in.
// It is told which of the device's servers are the platform's, and says
// which it found.
type ChangeFunc func(ctx context.Context, t devmgmt.Target, platform devmgmt.Platform, ours devmgmt.Ours, key string) (devmgmt.Report, error)

const (
	// seenFor is how far back the log is read for the addresses a device
	// sends to.
	seenFor = 30 * 24 * time.Hour
	// maxWrites is how many devices one run may log in to: the rest wait
	// for the next hour.
	maxWrites = 25
	// keyWriteTime is how long writing a key into one device may take.
	keyWriteTime = 2 * time.Minute
)

// Rotator does the module's work: it follows the changes of key under
// way, ends them, starts the ones that are due, and writes keys into
// devices.
type Rotator struct {
	Store  Store
	Change ChangeFunc
	Now    func() time.Time
	Log    *slog.Logger

	// mu has one run at a time; writing names the devices being written
	// just now, so that two sessions never configure one device at once.
	mu      sync.Mutex
	writing map[string]bool
}

// New makes a rotator over a store.
func New(st Store, log *slog.Logger) *Rotator {
	return &Rotator{Store: st, Change: devmgmt.ChangeKey, Now: time.Now, Log: log, writing: map[string]bool{}}
}

func (r *Rotator) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Rotator) log() *slog.Logger {
	if r.Log != nil {
		return r.Log
	}
	return slog.Default()
}

// changeOf is the change of key under way on a device, if any.
func changeOf(d model.Device) *model.KeyRotation {
	if d.TacacsKeyInfo == nil || d.TacacsKeyInfo.Rotation == nil || d.TacacsKeyInfo.Rotation.Previous == "" {
		return nil
	}
	return d.TacacsKeyInfo.Rotation
}

// Policy is the module's settings: the default while none were set.
func (r *Rotator) Policy(ctx context.Context) (Policy, error) {
	raw, err := r.Store.GetSetting(ctx, Section)
	if errors.Is(err, store.ErrNotFound) {
		return Default(), nil
	}
	if err != nil {
		return Policy{}, fmt.Errorf("compliance: policy: %w", err)
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return Policy{}, fmt.Errorf("compliance: policy: %w", err)
	}
	return p.WithDefaults(), nil
}

// SetPolicy keeps the module's settings, once they are found sound.
func (r *Rotator) SetPolicy(ctx context.Context, p Policy) error {
	p = p.WithDefaults()
	if err := p.Validate(); err != nil {
		return fmt.Errorf("compliance: %w", err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return r.Store.PutSetting(ctx, Section, raw)
}

// Report is the module's page: its settings, and how every device's key
// stands.
type Report struct {
	Policy  Policy   `json:"policy"`
	Devices []Status `json:"devices"`
}

// Counts sums the report's devices by state, for the headline.
func (rep Report) Counts() map[State]int {
	out := map[State]int{}
	for _, s := range rep.Devices {
		out[s.State]++
	}
	return out
}

func (r *Rotator) Report(ctx context.Context) (Report, error) {
	rep := Report{}
	policy, err := r.Policy(ctx)
	if err != nil {
		return rep, err
	}
	rep.Policy = policy
	statuses, err := r.statuses(ctx, policy)
	if err != nil {
		return rep, err
	}
	rep.Devices = make([]Status, 0, len(statuses))
	for _, s := range statuses {
		rep.Devices = append(rep.Devices, s)
	}
	sort.Slice(rep.Devices, func(i, j int) bool { return rep.Devices[i].Device < rep.Devices[j].Device })
	return rep, nil
}

// statuses is how every device stands, by name.
func (r *Rotator) statuses(ctx context.Context, policy Policy) (map[string]Status, error) {
	cfg, _, err := r.Store.LoadConfig(ctx)
	if err != nil {
		return nil, err
	}
	now := r.now()
	out := make(map[string]Status, len(cfg.Devices))
	for _, d := range cfg.Devices {
		out[d.Name] = policy.Assess(now, d)
	}
	return out, nil
}

// Status is how one device's key stands.
func (r *Rotator) Status(ctx context.Context, name string) (Status, error) {
	policy, err := r.Policy(ctx)
	if err != nil {
		return Status{}, err
	}
	statuses, err := r.statuses(ctx, policy)
	if err != nil {
		return Status{}, err
	}
	s, ok := statuses[name]
	if !ok {
		return Status{}, store.ErrNotFound
	}
	return s, nil
}

// Done is what one run did.
type Done struct {
	Off     bool              `json:"off,omitempty"`     // the module is switched off: nothing ran
	Started []string          `json:"started,omitempty"` // keys replaced on the platform
	Written []string          `json:"written,omitempty"` // devices the new key was written into
	Ended   []string          `json:"ended,omitempty"`   // devices whose old key was dropped
	Failed  map[string]string `json:"failed,omitempty"`  // device → why its key was not written
}

// Run is one pass of the module's work, an hour's worth:
//
//   - a device seen with its new key is marked so, and the change is
//     ended where it may be — or where the policy insists;
//   - keys that are due are replaced, the oldest first, up to the batch;
//   - the new key is written into every device waiting for it that may
//     be tried now.
//
// It does nothing while the module is switched off.
func (r *Rotator) Run(ctx context.Context) (Done, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var done Done
	policy, err := r.Policy(ctx)
	if err != nil {
		return done, err
	}
	if !policy.Enabled {
		done.Off = true
		return done, nil
	}
	cfg, _, err := r.Store.LoadConfig(ctx)
	if err != nil {
		return done, err
	}
	now := r.now()

	// What the devices sent: back to the oldest change under way, and
	// in any case far enough to know the addresses they use.
	since := now.Add(-seenFor)
	for _, d := range cfg.Devices {
		if ch := changeOf(d); ch != nil && d.TacacsKeyInfo.SetAt.Before(since) {
			since = d.TacacsKeyInfo.SetAt.Add(-time.Minute)
		}
	}
	activity, err := r.Store.KeyActivity(ctx, since)
	if err != nil {
		return done, err
	}
	platform := ReachedAt(activity)

	// Seen: a device that sent with its new key was given it.
	for _, d := range cfg.Devices {
		ch := changeOf(d)
		if ch == nil || !ch.SwitchedAt.IsZero() {
			continue
		}
		if last := activity[OwnAddress(d.IP)].LastCurrent; last.After(d.TacacsKeyInfo.SetAt) {
			if err := r.Store.TacacsKeySeen(ctx, d.Name, last); err != nil {
				return done, err
			}
			ch.SwitchedAt = last
		}
	}

	// Ended: where the device has moved over, and where the policy insists.
	for _, d := range cfg.Devices {
		if changeOf(d) == nil {
			continue
		}
		s := policy.Assess(now, d)
		if policy.MayEnd(now, s) || policy.MustEnd(now, s) {
			if err := r.Store.ClearTacacsPrevious(ctx, d.Name); err != nil {
				return done, err
			}
			done.Ended = append(done.Ended, d.Name)
		}
	}

	// Started: what is due, the oldest first, up to the batch — and what
	// was just left stranded by an expiring change or earlier, once its
	// last try is long enough ago.
	if cfg, _, err = r.Store.LoadConfig(ctx); err != nil { // as ending left it
		return done, err
	}
	if policy.AutoRotate {
		var due []model.Device
		for _, d := range cfg.Devices {
			s := policy.Assess(now, d)
			if changeOf(d) != nil {
				continue
			}
			if s.State == Due || s.State == Stranded && (s.TriedAt.IsZero() || !now.Before(s.TriedAt.Add(policy.retry()))) {
				due = append(due, d)
			}
		}
		sort.Slice(due, func(i, j int) bool { return due[i].TacacsKeyInfo.SetAt.Before(due[j].TacacsKeyInfo.SetAt) })
		if len(due) > policy.Batch {
			due = due[:policy.Batch]
		}
		for _, d := range due {
			if err := r.start(ctx, policy, d, now); err != nil {
				return done, err
			}
			done.Started = append(done.Started, d.Name)
		}
	}

	// Written: every device waiting for its new key that may be tried now.
	cfg, _, err = r.Store.LoadConfig(ctx) // as the above left it
	if err != nil {
		return done, err
	}
	var waiting []model.Device
	for _, d := range cfg.Devices {
		s := policy.Assess(now, d)
		if changeOf(d) == nil || !s.SavedAt.IsZero() || !s.Managed {
			continue
		}
		if s.TriedAt.IsZero() || !now.Before(s.TriedAt.Add(policy.retry())) {
			waiting = append(waiting, d)
		}
	}
	// Those never tried first, then the longest since a try.
	sort.Slice(waiting, func(i, j int) bool {
		a, b := changeOf(waiting[i]).TriedAt, changeOf(waiting[j]).TriedAt
		if a.IsZero() != b.IsZero() {
			return a.IsZero()
		}
		return a.Before(b)
	})
	if len(waiting) > maxWrites {
		waiting = waiting[:maxWrites]
	}
	for _, d := range waiting {
		written, err := r.write(ctx, policy, d, KnownFor(d, platform, SentTo(activity[OwnAddress(d.IP)].Servers)), now)
		switch {
		case err != nil:
			if done.Failed == nil {
				done.Failed = map[string]string{}
			}
			done.Failed[d.Name] = err.Error()
		case written:
			done.Written = append(done.Written, d.Name)
		}
	}
	return done, nil
}

// start replaces a device's key on the platform: the new one is its
// current key from now, and the one it had stays beside it — until the
// policy's moment when it sets one.
func (r *Rotator) start(ctx context.Context, policy Policy, d model.Device, now time.Time) error {
	until := time.Time{}
	if policy.ExpirePrevious {
		until = now.Add(policy.overlap())
	}
	if err := r.Store.RotateTacacsKey(ctx, d.Name, NewKey(), until); err != nil {
		return fmt.Errorf("compliance: rotate %s: %w", d.Name, err)
	}
	return nil
}

// write puts the device's current key into the device itself: into every
// server of the platform's the device has, the primary and its backups.
// What servers the device has is read off it here, and kept with it. What
// goes wrong is kept with the device and returned; it is never tried
// again here — a device that refuses the account locks it after a few
// tries. written says whether the device now holds the key; false
// without an error when someone else is writing it just now.
func (r *Rotator) write(ctx context.Context, policy Policy, d model.Device, known Known, now time.Time) (bool, error) {
	fail := func(format string, args ...any) (bool, error) {
		reason := fmt.Sprintf(format, args...)
		if err := r.Store.TacacsKeyDeployFailed(ctx, d.Name, now, reason); err != nil {
			r.log().Error("could not keep why a key was not written", "device", d.Name, "err", err)
		}
		return false, errors.New(reason)
	}
	m := d.Management
	profile, err := r.Store.Profile(ctx, m.Profile)
	if errors.Is(err, store.ErrNotFound) {
		return fail("%s: %s", WhyProfile, m.Profile)
	}
	if err != nil {
		return false, err
	}
	if r.writing[d.Name] {
		return false, nil
	}
	r.writing[d.Name] = true
	defer delete(r.writing, d.Name)

	target := devmgmt.Target{
		Address: Address(d), Port: m.Port, User: profile.Username, Password: profile.Password,
		EnablePassword: profile.EnablePassword, HostKey: m.HostKey, Timeout: 20 * time.Second,
	}
	// One device does not hold up the rest: a session is given its time,
	// and a device that hangs is let go of.
	ctx, cancel := context.WithTimeout(ctx, keyWriteTime)
	defer cancel()
	rep, err := r.Change(ctx, target, devmgmt.Platform(m.Platform), known.Ours(), d.TacacsKey)
	// What the device has, as it was found — kept with it, whether or not
	// the key could be written: it is what an administrator marks.
	if len(rep.Servers) > 0 {
		r.keep(ctx, d.Name, m.Servers, rep.Servers)
	}
	if err != nil {
		var mismatch devmgmt.HostKeyMismatch
		switch {
		case errors.As(err, &mismatch):
			return fail("%s: %s", WhyHostKey, devmgmt.Fingerprint(mismatch.Key))
		case errors.Is(err, devmgmt.ErrLogin):
			return fail("%s: %s refused the account", WhyLogin, target.Address)
		case errors.Is(err, devmgmt.ErrRejected):
			return fail("%s: %s", WhyRejected, strings.TrimPrefix(err.Error(), "devmgmt: the device rejected a command: "))
		case errors.Is(err, devmgmt.ErrNoEntry):
			if len(rep.Servers) == 0 {
				return fail("%s", WhyNoEntry)
			}
			var others []string
			for _, s := range rep.Servers {
				others = append(others, s.Address)
			}
			return fail("%s: %s", WhyAddress, strings.Join(others, ", "))
		case errors.Is(err, devmgmt.ErrUncommitted):
			return fail("%s: changes are waiting to be committed on it", WhyUncommitted)
		case errors.Is(err, devmgmt.ErrNotCommitted):
			return fail("%s: it sits in the device's candidate configuration", WhyNotCommitted)
		case errors.Is(err, devmgmt.ErrNotSaved):
			return fail("%s: it is in the running configuration only", WhyNotSaved)
		case errors.Is(err, devmgmt.ErrAsked):
			return fail("%s: %s", WhyAsked, strings.TrimPrefix(err.Error(), "devmgmt: "))
		default:
			return fail("%s: %s", WhyReached, strings.TrimPrefix(err.Error(), "devmgmt: "))
		}
	}
	if err := r.Store.TacacsKeyDeployed(ctx, d.Name, now, string(rep.Platform), rep.HostKey); err != nil {
		return false, err
	}
	if rep.Probed {
		// Made to send a login, it sent with the new key.
		if err := r.Store.TacacsKeySeen(ctx, d.Name, now); err != nil {
			return false, err
		}
	}
	r.log().Info("key written into device", "device", d.Name, "platform", rep.Platform,
		"entries", rep.Entries, "probed", rep.Probed)
	return true, nil
}

// ReachedAt is the addresses the platform is reached at, as the devices
// say by sending to them: every address in what the log said they sent to.
func ReachedAt(activity map[string]store.KeyActivity) map[string]bool {
	platform := map[string]bool{}
	for _, a := range activity {
		for _, s := range a.Servers {
			platform[norm(s)] = true
		}
	}
	return platform
}

// keep records the servers read off a device, with what was said of those
// already on record.
func (r *Rotator) keep(ctx context.Context, name string, existing []model.DeviceServer, found []devmgmt.Server) {
	// Kept though the session's time ran out: it is what was read before.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := r.Store.SetDeviceServers(ctx, name, Kept(existing, found)); err != nil {
		r.log().Error("could not keep the servers read off a device", "device", name, "err", err)
	}
}

// finish ends the device's change where it may be, now that its key was
// written into it.
func (r *Rotator) finish(ctx context.Context, policy Policy, name string, now time.Time) error {
	cfg, _, err := r.Store.LoadConfig(ctx)
	if err != nil {
		return err
	}
	for _, d := range cfg.Devices {
		if d.Name == name && policy.MayEnd(now, policy.Assess(now, d)) {
			return r.Store.ClearTacacsPrevious(ctx, name)
		}
	}
	return nil
}

// RotateNow replaces a device's key at once — due or not — and writes it
// into the device where the platform can log in.
func (r *Rotator) RotateNow(ctx context.Context, name string) (Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	policy, err := r.Policy(ctx)
	if err != nil {
		return Status{}, err
	}
	if !policy.Enabled {
		return Status{}, ErrOff
	}
	d, err := r.device(ctx, name)
	if err != nil {
		return Status{}, err
	}
	if d.TacacsKey == "" {
		return Status{}, ErrNoKey
	}
	if changeOf(d) != nil {
		return Status{}, ErrOpen
	}
	now := r.now()
	if err := r.start(ctx, policy, d, now); err != nil {
		return Status{}, err
	}
	r.log().Info("key replaced on request", "device", name)
	return r.deliver(ctx, policy, name, now)
}

// DeployNow writes a device's current key into the device at once, for a
// change that is under way — one an administrator started by hand, or
// one whose writing failed and is not to wait for the next try.
func (r *Rotator) DeployNow(ctx context.Context, name string) (Status, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	policy, err := r.Policy(ctx)
	if err != nil {
		return Status{}, err
	}
	if !policy.Enabled {
		return Status{}, ErrOff
	}
	d, err := r.device(ctx, name)
	if err != nil {
		return Status{}, err
	}
	if changeOf(d) == nil {
		return Status{}, ErrOpen
	}
	return r.deliver(ctx, policy, name, r.now())
}

// EndNow drops the key before a device's current one, on an
// administrator's word that the device is over.
func (r *Rotator) EndNow(ctx context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.Store.ClearTacacsPrevious(ctx, name)
}

// deliver writes the device's key into it — taking no note of when the
// last try was — and says how the device stands after.
func (r *Rotator) deliver(ctx context.Context, policy Policy, name string, now time.Time) (Status, error) {
	activity, err := r.Store.KeyActivity(ctx, now.Add(-seenFor))
	if err != nil {
		return Status{}, err
	}
	platform := ReachedAt(activity)
	d, err := r.device(ctx, name)
	if err != nil {
		return Status{}, err
	}
	if !Managed(d) {
		return r.Status(ctx, name)
	}
	if _, err := r.write(ctx, policy, d, KnownFor(d, platform, SentTo(activity[OwnAddress(d.IP)].Servers)), now); err != nil {
		// How it stands is the answer; the device keeps why.
		r.log().Warn("key not written into device", "device", name, "err", err)
	}
	if err := r.finish(ctx, policy, name, now); err != nil {
		return Status{}, err
	}
	return r.Status(ctx, name)
}

func (r *Rotator) device(ctx context.Context, name string) (model.Device, error) {
	cfg, _, err := r.Store.LoadConfig(ctx)
	if err != nil {
		return model.Device{}, err
	}
	for _, d := range cfg.Devices {
		if d.Name == name {
			return d, nil
		}
	}
	return model.Device{}, store.ErrNotFound
}
