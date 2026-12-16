package compliance

import (
	"net/netip"

	"halocta/internal/devmgmt"
	"halocta/internal/model"
)

// Which of a device's servers the key goes into
// (docs/design.md, section 3.3). A device may be configured with more
// than one address of the platform's — a primary and a backup — and each
// of them holds the device's key. They are the device's own, not a setting
// every device shares: the platform reads them off the device when it logs
// in to it, and keeps them with the device.

// Known is what tells a device's servers apart.
type Known struct {
	// Platform: addresses any device has been seen sending to. Each is one
	// the platform is reached at.
	Platform map[string]bool
	// Seen: the addresses this device has been seen sending to.
	Seen map[string]bool
	// Marked: what an administrator said of this device's servers, by
	// address — that it is the platform's, or that it is not.
	Marked map[string]bool
}

// Ours says which of the device's servers are the platform's own. An
// administrator's word stands; then what the devices send says — to this
// address, from this device or another; then a device with one server has
// it from the platform: it is the platform that lets its administrators
// in. Two and more, with nothing to go by, and nothing is written: the
// addresses are kept with the device for the administrator to mark.
func (k Known) Ours() devmgmt.Ours { return k.is }

func (k Known) is(found []string, address string) bool {
	address = norm(address)
	if ours, marked := k.Marked[address]; marked {
		return ours
	}
	if k.Seen[address] || k.Platform[address] {
		return true
	}
	return len(found) == 1
}

// KnownFor is what tells a device's servers apart: what the log says the
// devices send to (platform), what it says this one sends to (seen), and
// what an administrator said of its servers.
func KnownFor(d model.Device, platform, seen map[string]bool) Known {
	return Known{Platform: platform, Seen: seen, Marked: Marked(d)}
}

// Marked is the device's servers an administrator has spoken for, by
// address: theirs, or not.
func Marked(d model.Device) map[string]bool {
	marked := map[string]bool{}
	if d.Management != nil {
		for _, s := range d.Management.Servers {
			if s.Marked || s.Entered {
				marked[norm(s.Address)] = s.Ours
			}
		}
	}
	return marked
}

// SentTo is the set of addresses in a list of them, to look one up in.
func SentTo(addresses []string) map[string]bool {
	out := make(map[string]bool, len(addresses))
	for _, a := range addresses {
		out[norm(a)] = true
	}
	return out
}

// Kept is the device's servers once the platform has read its
// configuration: those it found, in the device's order — each as the
// reading recognized it, unless an administrator has spoken for it — and
// those an administrator entered that the device did not show.
func Kept(existing []model.DeviceServer, found []devmgmt.Server) []model.DeviceServer {
	var out []model.DeviceServer
	for _, f := range found {
		s := model.DeviceServer{Address: f.Address, Ours: f.Ours}
		if old := of(existing, f.Address); old != nil && (old.Marked || old.Entered) {
			// What was said of it stands; the device has it after all.
			s, s.Entered = *old, false
		}
		out = append(out, s)
	}
	for _, old := range existing {
		if old.Entered && of(out, old.Address) == nil {
			out = append(out, old)
		}
	}
	return out
}

// Stated is the device's servers once an administrator has sent them as
// they see them — a device form's list. A server sent as it stands, that
// nobody spoke for, is left to be found out: sending the form is not
// speaking for it. One sent otherwise is spoken for from now on. One that
// is not on record is entered, and stays until the administrator takes it
// off; those read off the device are the device's to change.
func Stated(existing, sent []model.DeviceServer) []model.DeviceServer {
	if sent == nil { // nothing said
		return append([]model.DeviceServer{}, existing...)
	}
	out := append([]model.DeviceServer{}, existing...)
	said := make(map[string]bool, len(sent))
	for _, s := range sent {
		said[norm(s.Address)] = true
		s.Marked, s.Entered = true, false
		i := indexOf(out, s.Address)
		if i < 0 {
			s.Entered = true
			out = append(out, s)
			continue
		}
		old := out[i]
		if old.Entered {
			s.Entered = true // it stays the administrator's until the device shows it
		}
		if !old.Marked && !old.Entered && old.Ours == s.Ours {
			continue
		}
		out[i] = s
	}
	kept := out[:0]
	for _, s := range out {
		if s.Entered && !said[norm(s.Address)] {
			continue
		}
		kept = append(kept, s)
	}
	return kept
}

func indexOf(list []model.DeviceServer, address string) int {
	n := norm(address)
	for i := range list {
		if norm(list[i].Address) == n {
			return i
		}
	}
	return -1
}

func of(list []model.DeviceServer, address string) *model.DeviceServer {
	if i := indexOf(list, address); i >= 0 {
		return &list[i]
	}
	return nil
}

// Addresses is the device's recorded servers: those that are the
// platform's own, and the others.
func Addresses(d model.Device) (ours, others []string) {
	if d.Management != nil {
		for _, s := range d.Management.Servers {
			if s.Ours {
				ours = append(ours, s.Address)
			} else {
				others = append(others, s.Address)
			}
		}
	}
	return ours, others
}

// norm is an address as addresses are compared by: unmapped, and written
// one way. What cannot be parsed is compared as it is.
func norm(address string) string {
	if addr, err := netip.ParseAddr(address); err == nil {
		return addr.Unmap().String()
	}
	return address
}
