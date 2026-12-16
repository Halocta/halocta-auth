package sidecar

import (
	"slices"
	"strings"
	"time"

	"halocta/internal/model"
)

// Only these two fields of a visitor's form outlive the handoff. They are
// local to this session and never belong to the reusable device grant.
type guestRegistration struct {
	visitor, company string
	resumed          bool
	startedAt        time.Time
}

// Call before replacing the original reservation with its activation.
// A grant that was already active came from tryResume, without a new form.
func (s *portalSession) guestRegistration() guestRegistration {
	if s.deviceFlow() != "registration" {
		return guestRegistration{}
	}
	if s.deviceGrant.State == "active" {
		return guestRegistration{resumed: true}
	}
	// A decoded field may still share backing storage with the full POST body.
	return guestRegistration{
		visitor: strings.Clone(s.registration["name"]),
		company: strings.Clone(s.registration["company"]),
	}
}

// GuestSessions reports applied registrations known to this node. A poll
// never contacts the coordinator, renews a grant or authorizes a device.
func (p *Portal) GuestSessions() model.GuestSessionReport {
	p.mu.Lock()
	snap, now := p.deps.Snap.Get(), time.Now()
	report := model.GuestSessionReport{Version: snap.Version, Sessions: []model.GuestSession{}}
	for _, s := range p.sessions {
		if s.deviceFlow() != "registration" {
			continue
		}
		// A quiet node may keep expired tickets until its next admission.
		// Release the private display fields without changing access state.
		if !s.validAt(snap, now) {
			s.guest = guestRegistration{}
			continue
		}
		if s.state != "granted" || s.guest.startedAt.IsZero() {
			continue
		}
		g := s.deviceGrant
		if g.ID != "" && (g.State != "active" || g.Version != snap.Version || !now.Before(g.ExpiresAt)) {
			s.guest = guestRegistration{}
			continue
		}
		profile := s.settings(snap)
		if profile == nil || profile.PortalPath != s.portalPath || !profile.OpenAt(now) {
			continue
		}
		if len(report.Sessions) == 4096 {
			report.Truncated = true
			break
		}
		row := model.GuestSession{
			Portal: profile.Path(), MAC: s.key.mac, NAS: s.key.nas, Device: s.device,
			IP: s.clientIP, SSID: s.ssid, Method: s.method, Source: "cwa",
			Visitor: s.guest.visitor, Company: s.guest.company, Resumed: s.guest.resumed,
			Policy: s.policy, StartedAt: s.guest.startedAt.UTC(), ExpiresAt: s.expires.UTC(),
		}
		if s.key.gateway != "" {
			row.Source = "gateway"
		}
		if s.method == "sponsor" {
			row.Approver = s.actor
		}
		if g.ID != "" {
			row.EndpointGroup = g.EndpointGroup
			if g.ExpiresAt.Before(row.ExpiresAt) {
				row.ExpiresAt = g.ExpiresAt.UTC()
			}
			if g.RememberMinutes > 0 && !g.RememberUntil.IsZero() {
				until := g.RememberUntil.UTC()
				row.RememberUntil = &until
			}
		}
		report.Sessions = append(report.Sessions, row)
	}
	p.mu.Unlock()
	// Validate outside the authentication lock. A malformed observation must
	// not discard the other guests in this snapshot.
	n := len(report.Sessions)
	report.Sessions = slices.DeleteFunc(report.Sessions, func(row model.GuestSession) bool {
		return !row.Valid(now)
	})
	report.Truncated = report.Truncated || n != len(report.Sessions)
	slices.SortFunc(report.Sessions, func(a, b model.GuestSession) int {
		return b.StartedAt.Compare(a.StartedAt)
	})
	return report
}
