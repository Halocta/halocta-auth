package sidecar

import (
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
)

// A self-created guest account is local to the serving node and portal.
// It is never looked up in the site directory or pre-issued pass store.
type signupKey struct {
	portal, username string
}
type guestSignup struct {
	registration map[string]string
	hash         string
	expires      time.Time
	version      int64
}

func (p *Portal) signup(s portalSession, user, password string, create bool) (time.Time, bool) {
	v := s.settings(p.deps.Snap.Get())
	key := signupKey{s.portalPath, user}
	limitKey := "portal-signup:" + s.portalPath + ":" + user
	if v == nil || v.SignupMinutes <= 0 || !model.ValidLocalUsername(user) || !model.ValidPortalPassPassword(password) || p.deps.locked(limitKey) {
		return time.Time{}, false
	}
	now := time.Now()
	p.mu.Lock()
	record, exists := p.signups[key]
	exists = exists && record.version == s.version && now.Before(record.expires)
	p.mu.Unlock()
	if !create {
		if !exists || !identity.Verify(record.hash, password) {
			p.deps.noteFailure(limitKey)
			return time.Time{}, false
		}
		return record.expires, true
	}
	if exists {
		return time.Time{}, false
	}
	hash, err := identity.Hash(password)
	if err != nil {
		return time.Time{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	live := p.tokens[s.token]
	now = time.Now()
	if live == nil || live.state != "pending" || live.signupCreated || !live.submitted.IsZero() ||
		!live.validAt(p.deps.Snap.Get(), now) {
		return time.Time{}, false
	}
	if p.signups == nil {
		p.signups = make(map[signupKey]guestSignup)
	}
	for k, record := range p.signups {
		if record.version != s.version || !now.Before(record.expires) {
			delete(p.signups, k)
		}
	}
	if _, found := p.signups[key]; found || len(p.signups) >= 4096 {
		return time.Time{}, false
	}
	live.signupCreated = true
	expires := now.Add(time.Duration(v.SignupMinutes) * time.Minute)
	p.signups[key] = guestSignup{hash: hash, expires: expires, version: s.version, registration: s.registration}
	return expires, true
}
