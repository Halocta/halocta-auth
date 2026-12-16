package sidecar

import (
	"crypto/sha256"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/snapshot"
)

// This binding is not a reusable credential. Revoking and reissuing a
// username, even with the same password, generates a different salted hash.
type guestPassBinding struct {
	username string
	digest   [32]byte
	minutes  int
	expires  time.Time
}

func bindGuestPass(v model.PortalPass) guestPassBinding {
	return guestPassBinding{v.Username, sha256.Sum256([]byte(v.Hash)), v.Minutes, v.ExpiresAt.UTC()}
}

func (p *Portal) verifyGuestPass(username, password string) (guestPassBinding, bool) {
	key := "portal-pass:" + username
	if !model.ValidLocalUsername(username) || len(password) > 256 || p.deps.locked(key) {
		return guestPassBinding{}, false
	}
	pass, ok := p.deps.Snap.Get().PortalPass(username)
	if !ok || !identity.Verify(pass.Hash, password) {
		p.deps.noteFailure(key)
		return guestPassBinding{}, false
	}
	return bindGuestPass(pass), true
}

func (s portalSession) passValid(snap *snapshot.Snapshot) bool {
	if s.pass.username == "" {
		return s.method != "guest-pass"
	}
	// Approval replaces the actor with the employee, not the credential
	// whose expiry, revocation and session limit apply to the visitor.
	v, ok := snap.PortalPass(s.pass.username)
	return ok && bindGuestPass(v) == s.pass
}

func (s portalSession) timeout(reply authResponse, settings *model.PortalSettings, now time.Time) (int, error) {
	limit := 3600
	if settings == nil {
		return 0, portalDenial{"portal disabled", "门户配置已更改，请重新连接。"}
	}
	switch {
	case s.pass.username != "":
		// A long pass is still capped by RADIUS policy and its absolute
		// expiry. Zero seconds is never returned as a usable grant.
		limit = min(s.pass.minutes*60, int(s.pass.expires.Sub(now)/time.Second))
	case s.method == "signup" || s.method == "signup-login":
		limit = min(settings.SignupMinutes*60, int(s.signupExpiry.Sub(now)/time.Second))
	case s.method == "byod":
		limit = settings.BYODMinutes * 60
	case (s.method == "self-register" || s.method == "sponsor") && settings.GuestMinutes > 0:
		limit = settings.GuestMinutes * 60
	}
	if g := s.deviceGrant; g.ID != "" {
		limit = min(limit, g.Minutes*60)
		if g.LimitUntil != nil {
			limit = min(limit, int(g.LimitUntil.Sub(now)/time.Second))
		}
		if g.State == "active" {
			limit = min(limit, int(g.ExpiresAt.Sub(now)/time.Second))
		}
	}
	if s.accountExpiry != nil {
		limit = min(limit, int(s.accountExpiry.Sub(now)/time.Second))
	}
	if settings.PortalLimit > 0 {
		limit = min(limit, settings.PortalLimit*60)
	}
	if settings.AccessUntil != nil {
		limit = min(limit, int(settings.AccessUntil.Sub(now)/time.Second))
	}
	return portalTimeout(reply, limit)
}
