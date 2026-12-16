package snapshot

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
)

// Directory composes the local user table with the configured LDAP
// sources and the endpoint (MAB) registry (docs/design.md section 4.2):
// local users always win, directory users resolve live at authentication
// time. All methods are read-only and safe for concurrent use.
type Directory struct {
	userGroups map[string]bool
	limits     map[string]map[string]model.DirectoryUser
	factors    map[string]map[string]string
	// Only a request-scoped sponsor view requires these additional AD SIDs.
	sponsorSources map[string]bool
	guestSources   map[string]bool // A source default group makes every member a guest.
	sponsorLogin   bool
	local          *identity.Local
	ldaps          []*identity.LDAP
	// order is the authentication chain: the active identity sequence
	// with "local" as a first-class entry, or — on a site node whose site
	// has a chain of its own — exactly that chain.
	order []orderedSource
	// budget bounds the whole chain on one login when the site sets one.
	budget time.Duration
	// Warnings say what was configured and could not be used.
	Warnings []string
	byMAC    map[string]model.Endpoint
	// groupZone maps a user group to the zone set on it, and zoneCache
	// holds every zone named in the snapshot. Both are filled once at
	// build, so resolving a requester's zone on the request path is a
	// map lookup.
	groupZone map[string]*time.Location
	zoneCache map[string]*time.Location
}

func (d *Directory) requiresSID(source string) bool {
	return len(d.limits[source]) > 0 || len(d.factors[source]) > 0 || (d.sponsorLogin && d.sponsorSources[source])
}

func (d *Directory) Factor(source, principal, fallback string) string {
	if secret, ok := d.factors[source][principal]; ok {
		return secret
	}
	return fallback
}

// LoadZone parses an IANA time zone name (Asia/Shanghai). nil for an empty
// or unknown name: callers treat an unusable zone as no zone at all.
func LoadZone(name string) *time.Location {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	loc, err := time.LoadLocation(name)
	if err != nil {
		return nil
	}
	return loc
}

// Zone resolves the time zone of a requester for time ranges set to the
// user's zone: the zone set on the user, else that of the first of the
// user's groups (in membership order) that sets one. nil when no zone is
// known; an unset or unparseable zone counts as unset.
func (d *Directory) Zone(tz string, groups []string) *time.Location {
	if tz = strings.TrimSpace(tz); tz != "" {
		if loc := d.zoneCache[tz]; loc != nil {
			return loc
		}
	}
	for _, g := range groups {
		if loc, ok := d.groupZone[g]; ok {
			return loc
		}
	}
	return nil
}

// NormalizeMAC canonicalizes the common MAC notations to aa:bb:cc:dd:ee:ff.
func NormalizeMAC(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.Contains(s, ".") {
		if mac, err := net.ParseMAC(s); err == nil && len(mac) == 6 {
			return mac.String()
		}
	}
	s = strings.NewReplacer("-", ":", ".", ":", " ", ":").Replace(s)
	if len(s) == 12 { // bare hex, e.g. from switch User-Name
		var parts []string
		for i := 0; i < 12; i += 2 {
			parts = append(parts, s[i:i+2])
		}
		return strings.Join(parts, ":")
	}
	return s
}

// IsMAC reports whether the string looks like a MAC address (MAB marker).
func IsMAC(s string) bool {
	n := NormalizeMAC(s)
	if len(n) != 17 {
		return false
	}
	for i, c := range n {
		if i%3 == 2 {
			if c != ':' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// LookupEndpoint resolves an endpoint by MAC in any common notation.
func (d *Directory) LookupEndpoint(mac string) (model.Endpoint, bool) {
	e, ok := d.byMAC[NormalizeMAC(mac)]
	return e, ok
}

// Resolved is the outcome of a directory lookup.
type Resolved struct {
	Blocked   bool
	ExpiresAt *time.Time
	SID       string // AD objectSid, used to bind directory groups to the verified Windows account.
	Username  string
	Groups    []string
	// Source is the name of the source that resolved the user ("local"
	// for the platform's own store).
	Source string
	// MFASecret carries the factor bound to the verified local account or AD SID.
	MFASecret string
	Local     bool
	// Loc is the user's time zone (see Zone); nil when none is set, in
	// which case time ranges set to the user's zone do not match.
	Loc *time.Location
}

// Verdict is how a password check ended, beyond granted or not — what a
// caller that counts a user's failures needs to know.
type Verdict int

const (
	// VerdictGranted: a source granted the password.
	VerdictGranted Verdict = iota
	// VerdictRefused: a source that has the user refused the password, or
	// no source knows the user.
	VerdictRefused
	// VerdictUnverifiable: nothing was checked. A source that might have
	// known the user could not be asked, and none that answered refused —
	// a directory outage. The login is not granted, but it is no failure
	// of the user's, and must not count towards a lockout: else the users
	// of a dead directory lock themselves out by trying, and stay locked
	// after it comes back.
	VerdictUnverifiable
)

// VerifyPassword proves the password against the source chain; ok is
// whether a source granted it.
func (d *Directory) VerifyPassword(ctx context.Context, username, password string) (Resolved, bool) {
	res, verdict := d.Check(ctx, username, password)
	if verdict != VerdictGranted {
		return Resolved{}, false
	}
	return res, true
}

// Check walks the source chain in order and answers with the first source
// that decides (docs/design-distributed.md, section 6.2):
//
//	how a source answers               | what the chain does
//	the password is right              | grants
//	the source could not be asked      | tries the next: a failure is not a decision
//	the source has no such user        | tries the next: another source may know them
//	it has the user, and refused them  | refuses; no other source is tried
//
// The last is deliberate (decision D4): a password tried against every
// directory in turn is password spraying, and locks accounts. The whole
// chain takes no longer than the site's budget. A refusal from a known
// source carries only its name for the authentication audit.
func (d *Directory) Check(ctx context.Context, username, password string) (Resolved, Verdict) {
	return d.CheckWithPassword(ctx, username, password, func(Resolved) string { return password })
}

// PortalLogin limits a group-restricted password form to the site's local
// source. Never try its credentials in another directory or add a source
// that was omitted from the site's authentication chain.
func (d *Directory) PortalLogin(p *model.PortalSettings) *Directory {
	if p != nil && p.Password && len(p.LoginGroups) == 0 {
		return d
	}
	view := *d
	view.order = nil
	if p != nil && p.Password {
		for i, source := range d.order {
			if source.local {
				view.order = d.order[i : i+1]
				break
			}
		}
	}
	return &view
}

// sponsorView takes a shallow copy, sharing the immutable directory data.
// A source-qualified name selects exactly one entry in the site's chain.
// Unqualified SAM names and UPNs retain the site's normal source precedence.
func (d Directory) sponsorView(login string) (*Directory, string) {
	d.sponsorLogin = true
	source, name, qualified := strings.Cut(login, `\`)
	if !qualified {
		return &d, login
	}
	if source == "" || name == "" || strings.Contains(name, `\`) {
		return nil, ""
	}
	for i, s := range d.order {
		if source == s.name {
			d.order = d.order[i : i+1]
			return &d, name
		}
	}
	return nil, ""
}

// CheckSponsor resolves an approver's source and immutable AD identity while
// checking the password. Portal policy separately decides who may approve.
func (d *Directory) CheckSponsor(ctx context.Context, login, password string) (Resolved, Verdict) {
	view, name := d.sponsorView(login)
	if view == nil || name == "" || password == "" {
		return Resolved{}, VerdictRefused
	}
	return view.Check(ctx, name, password)
}

// LookupSponsor rechecks the original login, including any source qualifier.
// Callers must compare Source and SID to the authenticated identity.
func (d *Directory) LookupSponsor(ctx context.Context, login string) (Resolved, bool) {
	view, name := d.sponsorView(login)
	if view == nil || name == "" {
		return Resolved{}, false
	}
	return view.LookupCertificate(ctx, name)
}

// CheckWithPassword lets a protocol separate the OTP for the resolved identity before
// verifying its password. Sources without enrollable identities use the full input.
func (d *Directory) CheckWithPassword(ctx context.Context, username, password string, passwordFor func(Resolved) string) (Resolved, Verdict) {
	if d.budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.budget)
		defer cancel()
	}
	unasked := false // a source that might have known the user could not be asked
	for _, s := range d.order {
		if s.local {
			u, ok := d.local.Lookup(username)
			if !ok {
				continue
			}
			user := Resolved{ExpiresAt: u.ExpiresAt, Username: username, Groups: u.Groups, MFASecret: d.Factor("local", u.Username, u.MFASecret), Local: true,
				Loc: d.Zone(u.TZ, u.Groups), Source: s.name}
			if !d.local.VerifyPassword(username, passwordFor(user)) {
				return Resolved{Source: s.name}, VerdictRefused
			}
			return user, VerdictGranted
		}
		if ad, ok := s.src.(*identity.LDAP); ok && ad.IsAD() && d.requiresSID(s.name) {
			res, outcome := d.routedFactor(ctx, ad, s.name, username, passwordFor)
			switch outcome {
			case identity.Granted:
				return res, VerdictGranted
			case identity.Denied:
				return Resolved{Source: s.name}, VerdictRefused
			case identity.Unreachable:
				unasked = true
			}
			continue
		}
		groups, outcome := s.src.Check(ctx, username, password)
		switch outcome {
		case identity.Granted:
			return Resolved{Username: username, Groups: groups, Loc: d.Zone("", groups), Source: s.name}, VerdictGranted
		case identity.Denied:
			return Resolved{Source: s.name}, VerdictRefused
		case identity.Unreachable:
			unasked = true
		}
	}
	if unasked {
		return Resolved{}, VerdictUnverifiable
	}
	return Resolved{}, VerdictRefused // nobody knows the user
}

// LocalOnly reports whether the password path consults only the snapshot's
// local account store. Caching is safe for this chain and snapshot.
func (d *Directory) LocalOnly() bool {
	return len(d.order) == 1 && d.order[0].local
}

// Health is how each directory source of the chain is doing.
func (d *Directory) Health() []identity.Health {
	var out []identity.Health
	for _, s := range d.order {
		if !s.local {
			out = append(out, s.src.Health()...)
		}
	}
	return out
}

// ADAccount checks account status and resolves group and OU membership only in
// the AD source paired with this site's domain membership.
func (d *Directory) IsADSource(source string) bool {
	for _, s := range d.order {
		if s.name == source {
			ad, ok := s.src.(*identity.LDAP)
			return ok && ad.IsAD()
		}
	}
	return false
}

func (d *Directory) ADAccount(ctx context.Context, source, username string) (Resolved, identity.Outcome) {
	if d.budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.budget)
		defer cancel()
	}
	for _, s := range d.order {
		if s.name != source {
			continue
		}
		ad, ok := s.src.(*identity.LDAP)
		if !ok || !ad.IsAD() {
			break
		}
		if d.requiresSID(source) {
			return d.routedFactor(ctx, ad, source, username, nil)
		}
		groups, outcome := ad.CheckCertificate(ctx, username)
		if outcome != identity.Granted {
			return Resolved{}, outcome
		}
		return Resolved{Username: username, Groups: groups, Loc: d.Zone("", groups), Source: source}, outcome
	}
	return Resolved{}, identity.Unreachable
}

// Lookup returns the group membership (and MFA secret for local users)
// without credential checking — used by the authorization path.
func (d *Directory) Lookup(ctx context.Context, username string) (Resolved, bool) {
	return d.lookup(ctx, username, false)
}

// LookupCertificate resolves the account after the engine has verified its
// client certificate. A disabled local account stops the search.
func (d *Directory) LookupCertificate(ctx context.Context, username string) (Resolved, bool) {
	if d.budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, d.budget)
		defer cancel()
	}
	return d.lookup(ctx, username, true)
}

func (d *Directory) lookup(ctx context.Context, username string, certificate bool) (Resolved, bool) {
	for _, s := range d.order {
		if s.local {
			u, ok := d.local.Lookup(username)
			if !ok {
				continue
			}
			if u.Disabled {
				return Resolved{Blocked: true}, false
			}
			return Resolved{ExpiresAt: u.ExpiresAt, Username: username, Groups: u.Groups, MFASecret: d.Factor("local", u.Username, u.MFASecret), Local: true,
				Loc: d.Zone(u.TZ, u.Groups), Source: s.name}, true
		}
		if (certificate && d.requiresSID(s.name)) || len(d.limits[s.name]) > 0 {
			if ad, ok := s.src.(*identity.LDAP); ok && ad.IsAD() {
				res, outcome := d.routedFactor(ctx, ad, s.name, username, nil)
				if outcome == identity.Granted {
					return res, true
				}
				if outcome == identity.Denied || (len(d.limits[s.name]) > 0 && outcome == identity.Unreachable) {
					return Resolved{Blocked: true}, false
				}
				continue
			}
		}
		if certificate {
			groups, outcome := s.src.CheckCertificate(ctx, username)
			if outcome == identity.Denied {
				return Resolved{}, false
			}
			if outcome == identity.Granted {
				return Resolved{Username: username, Groups: groups, Loc: d.Zone("", groups), Source: s.name}, true
			}
			continue
		}
		_, groups, ok, err := s.src.Lookup(ctx, username)
		if errors.Is(err, identity.ErrDirectoryAccount) {
			return Resolved{}, false
		}
		if err != nil || !ok {
			continue
		}
		return Resolved{Username: username, Groups: groups, Loc: d.Zone("", groups), Source: s.name}, true
	}
	return Resolved{}, false
}

// Canonical returns the name to authenticate as. Some platforms append
// their AAA domain to the username (Huawei sends "user@default_admin").
// The exact name wins when it exists; otherwise, if a realm is present,
// the part before "@" is used when that account exists.
func (d *Directory) Canonical(ctx context.Context, username string) string {
	at := strings.Index(username, "@")
	if at <= 0 {
		return username
	}
	if !strings.EqualFold(username[at+1:], "default_admin") {
		for _, src := range d.ldaps {
			if src.IsAD() {
				return username
			}
		}
	}
	if d.exists(ctx, username) {
		return username
	}
	if local := username[:at]; d.exists(ctx, local) {
		return local
	}
	return username
}

// exists reports whether any source in the chain knows the username.
func (d *Directory) exists(ctx context.Context, username string) bool {
	for _, s := range d.order {
		if s.local {
			if _, ok := d.local.Lookup(username); ok {
				return true
			}
			continue
		}
		if _, _, ok, err := s.src.Lookup(ctx, username); err == nil && ok {
			return true
		}
	}
	return false
}

func (d *Directory) LocalAccountAllowed() bool {
	for _, s := range d.order {
		if s.local {
			return true
		}
	}
	return false
}

func (d *Directory) RoutedAD(ctx context.Context, source, name string, password *string) (Resolved, identity.Outcome) {
	budget := d.budget
	if budget == 0 {
		budget = defaultBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for _, s := range d.order {
		if s.name != source {
			continue
		}
		ad, ok := s.src.(*identity.LDAP)
		if ok && ad.IsAD() {
			if password == nil {
				return d.routedFactor(ctx, ad, source, name, nil)
			}
			return d.routedFactor(ctx, ad, source, name, func(Resolved) string { return *password })
		}
	}
	return Resolved{Source: source}, identity.Unreachable
}

func (d *Directory) MachineAccount(ctx context.Context, source, dns string) (Resolved, identity.Outcome) {
	budget := d.budget
	if budget == 0 {
		budget = defaultBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for _, s := range d.order {
		ad, ok := s.src.(*identity.LDAP)
		if s.name != source || !ok || !ad.IsAD() {
			continue
		}
		p, groups, outcome := ad.MachineAccount(ctx, dns)
		if outcome != identity.Granted {
			return Resolved{}, outcome
		}
		limit := d.limits[source][p.SID]
		if model.AccessBlocked(limit.Disabled, limit.ExpiresAt) {
			return Resolved{}, identity.Denied
		}
		return Resolved{Username: p.SAM, SID: p.SID, Groups: groups, Source: source, ExpiresAt: limit.ExpiresAt, Loc: d.Zone("", groups)}, identity.Granted
	}
	return Resolved{}, identity.Unreachable
}

func (d *Directory) routedFactor(ctx context.Context, ad *identity.LDAP, source, name string, passwordFor func(Resolved) string) (Resolved, identity.Outcome) {
	resolve := func(principal identity.ADPrincipal, groups []string) Resolved {
		limit := d.limits[source][principal.SID]
		return Resolved{Blocked: (principal.SID == "" && d.requiresSID(source)) || model.AccessBlocked(limit.Disabled, limit.ExpiresAt),
			ExpiresAt: limit.ExpiresAt, Username: principal.SAM, SID: principal.SID, Source: source, Groups: groups, Loc: d.Zone("", groups), MFASecret: d.Factor(source, principal.SID, "")}
	}
	var selectPassword func(identity.ADPrincipal, []string) string
	if passwordFor != nil {
		selectPassword = func(p identity.ADPrincipal, groups []string) string {
			user := resolve(p, groups)
			if user.Blocked {
				return ""
			}
			return passwordFor(user)
		}
	}
	principal, groups, outcome := ad.RoutedAccountWithPassword(ctx, name, selectPassword)
	user := resolve(principal, groups)
	if outcome == identity.Granted && user.Blocked {
		return Resolved{}, identity.Denied
	}
	return user, outcome
}
