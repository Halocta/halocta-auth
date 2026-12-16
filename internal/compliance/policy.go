// Package compliance is the security-compliance module: it keeps the keys
// devices share with the platform from growing old (docs/design.md,
// section 3.3).
//
// A key is replaced on the platform first — the old one stays accepted
// beside the new one — then written into the device, by the platform
// itself where it can log in there, and the old one is dropped once the
// device has been seen with the new one. Nothing goes dark in between.
//
// The module has one switch. Off, none of it runs: a key is then what an
// administrator sets by hand.
package compliance

import (
	"crypto/rand"
	"errors"
	"math/big"
	"net/netip"
	"time"

	"halocta/internal/model"
)

// Policy is the module's settings, as administrators keep them.
type Policy struct {
	// Enabled is the module's one switch.
	Enabled bool `json:"enabled"`
	// AutoRotate has a key that reached the policy's age replaced — on the
	// platform, and in the device where the platform can log in.
	AutoRotate bool `json:"auto_rotate"`
	// EveryDays is that age.
	EveryDays int `json:"every_days"`
	// OverlapDays is how long a device is given to move to a new key.
	OverlapDays int `json:"overlap_days"`
	// ExpirePrevious: a device not moved over in that time loses the old
	// key — it cannot authenticate until it is given the new one by hand.
	// Off, the default, the old key goes on letting the device in, and the
	// device is flagged until it is moved over.
	ExpirePrevious bool `json:"expire_previous"`
	// RetryHours is how long to wait before writing a key into a device
	// again after it failed. It is never short: an account the device
	// refuses is locked after a few tries, and a try is not repeated to
	// find out.
	RetryHours int `json:"retry_hours"`
	// Batch is how many devices one run may start a change on.
	Batch int `json:"batch"`
}

// Default is the policy an installation starts with: switched off, and
// ninety days with two weeks to move over once it is switched on.
func Default() Policy {
	return Policy{AutoRotate: true, EveryDays: 90, OverlapDays: 14, RetryHours: 24, Batch: 5}
}

// WithDefaults is the policy with what was left out filled in from the
// default, and its list never nil.
func (p Policy) WithDefaults() Policy {
	d := Default()
	if p.EveryDays == 0 {
		p.EveryDays = d.EveryDays
	}
	if p.OverlapDays == 0 {
		p.OverlapDays = d.OverlapDays
	}
	if p.RetryHours == 0 {
		p.RetryHours = d.RetryHours
	}
	if p.Batch == 0 {
		p.Batch = d.Batch
	}
	return p
}

// Validate says what is wrong with a policy, if anything.
func (p Policy) Validate() error {
	p = p.WithDefaults()
	if p.EveryDays < 1 || p.EveryDays > 3650 {
		return errors.New("every_days must be between 1 and 3650")
	}
	if p.OverlapDays < 1 || p.OverlapDays >= p.EveryDays {
		return errors.New("overlap_days must be at least 1 and less than every_days")
	}
	if p.RetryHours < 1 || p.RetryHours > 720 {
		return errors.New("retry_hours must be between 1 and 720")
	}
	if p.Batch < 1 || p.Batch > 100 {
		return errors.New("batch must be between 1 and 100")
	}
	return nil
}

func (p Policy) age() time.Duration     { return time.Duration(p.EveryDays) * 24 * time.Hour }
func (p Policy) overlap() time.Duration { return time.Duration(p.OverlapDays) * 24 * time.Hour }
func (p Policy) retry() time.Duration   { return time.Duration(p.RetryHours) * time.Hour }

// State is how a device's TACACS+ key stands.
type State string

const (
	// NoKey: the device has no key of its own — it takes that of the
	// range it is in, or is refused.
	NoKey State = "none"
	// Unknown: the key was set before this was kept track of.
	Unknown State = "unknown"
	// Fresh: not due.
	Fresh State = "ok"
	// Due: past the policy's age, not yet replaced.
	Due State = "due"
	// Rotating: a change is under way and going well.
	Rotating State = "rotating"
	// Failed: under way, and the last try to write the key into the device
	// did not work.
	Failed State = "failed"
	// Overdue: under way past the overlap, the old key still letting the
	// device in.
	Overdue State = "overdue"
	// Stranded: the old key is gone, and the device never took the new one.
	Stranded State = "stranded"
)

// Status is how one device's key stands, with what led there.
type Status struct {
	Device        string    `json:"device"`
	State         State     `json:"state"`
	SetAt         time.Time `json:"set_at,omitzero"`
	DueAt         time.Time `json:"due_at,omitzero"`
	PreviousHeld  bool      `json:"previous_held"`
	PreviousUntil time.Time `json:"previous_until,omitzero"`
	SwitchedAt    time.Time `json:"switched_at,omitzero"`
	SavedAt       time.Time `json:"saved_at,omitzero"`
	TriedAt       time.Time `json:"tried_at,omitzero"`
	Error         string    `json:"error,omitempty"`
	Attempts      int       `json:"attempts,omitempty"`
	// Managed: the platform can log in to the device and write its key.
	Managed bool      `json:"managed"`
	NextTry time.Time `json:"next_try,omitzero"`
	// Servers are the platform's addresses recorded on the device — read
	// off its configuration — that its key goes into.
	Servers []string `json:"servers,omitempty"`
	// Attention: something is wrong and will be said out loud. Hand: a
	// person has to change the key on the device, the platform cannot.
	Attention bool `json:"attention"`
	Hand      bool `json:"hand"`
}

// Address is where the platform reaches a device to change its key: the
// management address, else the device's own when it is a single one.
// "" when there is none — a range is not somewhere to log in to.
func Address(d model.Device) string {
	if d.Management != nil && d.Management.Address != "" {
		return d.Management.Address
	}
	return OwnAddress(d.IP)
}

// OwnAddress is a device entry's address when it is a single one — given
// as an address, or as a prefix of one address ("10.0.0.1/32") — and ""
// when it is a range. It is the address the authentication log knows the
// device by.
func OwnAddress(ip string) string {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return addr.Unmap().String()
	}
	if p, err := netip.ParsePrefix(ip); err == nil && p.Bits() == p.Addr().BitLen() {
		return p.Addr().Unmap().String()
	}
	return ""
}

// Managed says whether the platform can log in to a device: it has an
// address and an account.
func Managed(d model.Device) bool {
	return d.Management != nil && d.Management.Profile != "" && Address(d) != ""
}

// Assess is how a device's key stands at now.
func (p Policy) Assess(now time.Time, d model.Device) Status {
	p = p.WithDefaults()
	s := Status{Device: d.Name, Managed: Managed(d)}
	if d.TacacsKey == "" {
		s.State = NoKey
		return s
	}
	if d.TacacsKeyInfo != nil {
		s.SetAt = d.TacacsKeyInfo.SetAt
		if r := d.TacacsKeyInfo.Rotation; r != nil {
			s.PreviousHeld = r.Previous != ""
			s.PreviousUntil, s.SwitchedAt, s.SavedAt = r.PreviousUntil, r.SwitchedAt, r.SavedAt
			s.TriedAt, s.Error, s.Attempts = r.TriedAt, r.Error, r.Attempts
		}
	}
	ours, _ := Addresses(d)
	s.Servers = ours
	s.DueAt = s.SetAt.Add(p.age())
	overlapEnd := s.SetAt.Add(p.overlap())
	open := d.TacacsKeyInfo != nil && d.TacacsKeyInfo.Rotation != nil
	switch {
	case s.PreviousHeld:
		switch {
		case s.Error != "":
			s.State = Failed
			if !s.TriedAt.IsZero() {
				s.NextTry = s.TriedAt.Add(p.retry())
			}
		case s.SwitchedAt.IsZero() && !now.Before(overlapEnd):
			s.State = Overdue
		default:
			s.State = Rotating
		}
	case open && s.SwitchedAt.IsZero() && s.SavedAt.IsZero():
		// Over, and the device never took the key: it is on its own.
		s.State = Stranded
	case s.SetAt.IsZero():
		s.State = Unknown
	case !now.Before(s.DueAt):
		s.State = Due
	default:
		s.State = Fresh
	}
	s.Attention = s.State == Failed || s.State == Overdue || s.State == Stranded || s.State == Due
	// A person has to write the key where the platform cannot, and there
	// is one to write: one that is due, the new one of a change the device
	// has not been seen with, or one a device was left without.
	s.Hand = !s.Managed && d.TacacsKey != "" &&
		(s.State == Due || s.State == Stranded || s.PreviousHeld && s.SavedAt.IsZero() && s.SwitchedAt.IsZero())
	return s
}

// MayEnd says whether a change of key may be closed — the old key dropped
// — for a device in this state at now. The device has to have been seen
// with the new key, and the new key has to be known saved: by the
// platform, or — where a person does it — by the overlap having passed
// without a restart bringing the old one back.
func (p Policy) MayEnd(now time.Time, s Status) bool {
	if !s.PreviousHeld || s.SwitchedAt.IsZero() {
		return false
	}
	return !s.SavedAt.IsZero() || !now.Before(s.SetAt.Add(p.overlap()))
}

// MustEnd says whether the policy ends a change whether the device moved
// over or not: the overlap is over, and the old key is to expire.
func (p Policy) MustEnd(now time.Time, s Status) bool {
	return s.PreviousHeld && !now.Before(s.SetAt.Add(p.overlap())) && p.ExpirePrevious
}

// NewKey is a key for a device: 24 characters, about 140 bits, of four
// kinds — capital letters, small letters, digits, and "-" or "_" — with at
// least two of each. Nothing a device's command line gives a meaning is
// in it (no "?", quotes or blanks), and no device calls it weak: Huawei
// wants all four kinds and says so otherwise.
func NewKey() string {
	// Without 0, O, 1, I and l, in case a person ever has to read it out.
	kinds := []string{
		"ABCDEFGHJKLMNPQRSTUVWXYZ",
		"abcdefghijkmnopqrstuvwxyz",
		"23456789",
		"-_",
	}
	key := make([]byte, 0, 24)
	for _, kind := range kinds {
		for range 2 {
			key = append(key, kind[pick(len(kind))])
		}
	}
	for len(key) < 24 {
		kind := kinds[pick(len(kinds))]
		key = append(key, kind[pick(len(kind))])
	}
	// The kinds are shuffled, so the key does not wear its structure.
	for i := range key {
		j := i + pick(len(key)-i)
		key[i], key[j] = key[j], key[i]
	}
	return string(key)
}

// pick is a random number below n.
func pick(n int) int {
	k, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic("compliance: no randomness for a key: " + err.Error())
	}
	return int(k.Int64())
}
