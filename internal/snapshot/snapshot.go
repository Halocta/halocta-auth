// Package snapshot holds the immutable, fully-derived view of the
// configuration (users, devices, compiled policies) that request handling
// reads. Reloads build a new Snapshot and swap it atomically
// (docs/design.md sections 4.3 and 6.3).
package snapshot

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/policy"
	"halocta/internal/syslog"
)

// Snapshot is one immutable configuration generation.
type Snapshot struct {
	portalPasses    map[string]model.PortalPass
	portalDeadlines map[string]portalDeadline
	// PortalVersion advances when inputs to a Portal decision change. Branding
	// and logging changes must not revoke an already authorised guest.
	PortalVersion  int64
	portalInputs   [sha256.Size]byte
	MFAProtocols   model.MFAProtocols
	AccessPoints   model.APIndex
	AccessMappings model.RadiusAccessMappings
	PortalPage     model.PortalPage
	Portal         *model.PortalSettings
	Version        int64
	LoadedAt       time.Time
	Users          *identity.Local
	Policies       *policy.Engine
	// Directory composes the local table with LDAP sources for
	// authentication and group resolution.
	Directory *Directory
	// TacacsProfiles exposes profiles for enable-password lookups.
	TacacsProfiles []model.TacacsProfile
	// Syslog forwards authentication events to external collectors
	// configured in the snapshot (best effort, never blocks auth).
	Syslog *syslog.Forwarder
	// Site is the settings of the site this node belongs to; nil on a
	// node that is not a site node.
	Site    *model.SiteSettings
	devices []deviceNet
	// devicesByName is every entry by name, to find the device an
	// address belongs to.
	devicesByName map[string]model.Device
}

type deviceNet struct {
	device model.Device
	addr   netip.Prefix
	// prefixBits is 129 for exact-IP entries so they beat every CIDR in
	// longest-prefix matching.
	prefixBits int
}

// Build derives a Snapshot from raw configuration.
func Build(version int64, cfg model.Config) (*Snapshot, error) {
	if err := cfg.MFAProtocols.Validate(); err != nil {
		return nil, err
	}
	for _, rule := range cfg.Policies {
		if err := rule.ValidateAccessType(); err != nil {
			return nil, err
		}
		if !rule.Outputs.MFA.Valid() {
			return nil, fmt.Errorf("invalid MFA mode in policy %q", rule.Name)
		}
	}
	if cfg.Site != nil {
		if err := model.ValidateRadiusDomains(cfg.Site.RadiusDomains); err != nil {
			return nil, err
		}
	}
	if cfg.Portal != nil {
		if err := cfg.Portal.ValidateSnapshot(); err != nil {
			return nil, err
		}
	}
	var page model.PortalPage
	if cfg.PortalPage != nil {
		page = *cfg.PortalPage
		if err := page.Validate(); err != nil {
			return nil, err
		}
	}
	cfg = policy.RuntimeADGroups(cfg)
	dir := NewDirectory(cfg)
	sys := newSyslog(cfg)
	refs := policy.Refs{
		Devices:        cfg.Devices,
		TacacsProfiles: map[string]model.TacacsProfile{},
		RadiusProfiles: map[string]model.RadiusProfile{},
		CommandSets:    map[string]model.CommandSet{},
		TimeRanges:     map[string]model.TimeRange{},
	}
	for _, cs := range cfg.CommandSets {
		refs.CommandSets[cs.Name] = cs
	}
	for _, pr := range cfg.TacacsProfiles {
		refs.TacacsProfiles[pr.Name] = pr
	}
	for _, pr := range cfg.RadiusProfiles {
		refs.RadiusProfiles[pr.Name] = pr
	}
	for _, tr := range cfg.TimeRanges {
		refs.TimeRanges[tr.Name] = tr
	}
	if err := cfg.RadiusAccessMappings.Validate(); err != nil {
		return nil, err
	}
	aps, err := model.NewAPIndex(cfg.AccessPoints)
	if err != nil {
		return nil, err
	}
	s := &Snapshot{PortalVersion: version, MFAProtocols: cfg.MFAProtocols, AccessPoints: aps, AccessMappings: cfg.RadiusAccessMappings,
		Portal:         runtimePortal(cfg.Portal, dir),
		PortalPage:     page,
		Version:        version,
		LoadedAt:       time.Now(),
		Users:          dir.local,
		Policies:       policy.New(cfg.Policies, refs),
		Directory:      dir,
		TacacsProfiles: cfg.TacacsProfiles,
		Syslog:         sys,
		Site:           cfg.Site,
	}
	if cfg.Portal != nil && cfg.Portal.AnyPortal(model.PortalSettings.AcceptsGuestPasses) && cfg.Site != nil {
		s.portalPasses = make(map[string]model.PortalPass, len(cfg.Site.PortalPasses))
		for _, pass := range cfg.Site.PortalPasses {
			if _, exists := s.portalPasses[pass.Username]; exists {
				return nil, fmt.Errorf("duplicate guest pass")
			}
			s.portalPasses[pass.Username] = pass
		}
	}
	s.devicesByName = make(map[string]model.Device, len(cfg.Devices))
	for _, d := range cfg.Devices {
		s.devicesByName[d.Name] = d
		var p netip.Prefix
		if ip, err := netip.ParseAddr(d.IP); err == nil {
			p = netip.PrefixFrom(ip, ip.BitLen())
		} else {
			var err error
			p, err = netip.ParsePrefix(d.IP)
			if err != nil {
				return nil, fmt.Errorf("snapshot: device %s: bad ip %q: %w", d.Name, d.IP, err)
			}
		}
		s.devices = append(s.devices, deviceNet{device: d, addr: p.Masked(), prefixBits: p.Bits()})
	}
	return s, nil
}

// PortalPass is private to the site's Portal login, outside the general directory.
func (s *Snapshot) PortalPass(username string) (model.PortalPass, bool) {
	p, ok := s.portalPasses[username]
	return p, ok && p.Hash != "" && p.Minutes >= 1 && p.Minutes <= 1440 && time.Now().Before(p.ExpiresAt)
}

// Disabling an approver must take effect even if it leaves no available
// sponsors. Rejecting the whole reload would keep the old account active.
// Authentication and each approval still check the live expiry and groups.
func runtimePortal(settings *model.PortalSettings, dir *Directory) *model.PortalSettings {
	if settings == nil {
		return nil
	}
	p := settings.WithSponsorScope()
	p.LoginGroups = slices.Clone(settings.LoginGroups)
	for _, group := range p.LoginGroups {
		if !dir.userGroups[group] {
			// Preserve other workflows and never drop the last restriction.
			p.Password = false
			break
		}
	}
	p.PortalDevices = slices.Clone(settings.PortalDevices)
	for i, v := range p.Portals {
		inherited := v.WithNetwork(p)
		p.Portals[i] = *runtimePortal(&inherited, dir)
	}
	p.GatewayDevices = slices.Clone(settings.GatewayDevices)
	p.EmailDomains = slices.Clone(settings.EmailDomains)
	if p.HasGuestGroup([]string{p.SponsorGroup}) {
		p.SponsorGroup = ""
	}
	p.SponsorDirectory = nil
	for _, ref := range settings.SponsorDirectory {
		// Site snapshots only carry disabled or time-limited directory
		// records. An absent limit does not mean the AD object was removed.
		limit := dir.limits[ref.Source][ref.Principal]
		if dir.IsADSource(ref.Source) && !dir.guestSources[ref.Source] && !model.AccessBlocked(limit.Disabled, limit.ExpiresAt) {
			p.SponsorDirectory = append(p.SponsorDirectory, ref)
		}
	}
	p.SponsorUsers = nil
	if slices.ContainsFunc(dir.order, func(s orderedSource) bool { return s.local }) {
		for _, name := range settings.SponsorUsers {
			u, ok := dir.local.Lookup(name)
			if ok && !u.Disabled && !p.HasGuestGroup(u.Groups) {
				p.SponsorUsers = append(p.SponsorUsers, name)
			}
		}
	}
	return &p
}

// DeviceByIP resolves who sent a request by its source address: the
// device, and the entry the address is in. A device is one device however
// many authentication addresses it has, so a request to any of them is its
// device's — named, grouped and vendor'd as the device is — while the entry
// is the address's own, with that address's keys and protocols.
// Longest-prefix matching; exact entries beat CIDRs.
func (s *Snapshot) DeviceByIP(ip string) (device, entry model.Device, ok bool) {
	if entry, ok = s.matchDevice(ip, false); !ok {
		return model.Device{}, model.Device{}, false
	}
	return s.deviceOf(entry), entry, true
}

// DeviceNamed is the device an entry's name stands for, with the entry:
// the device itself, or — where the name is that of one of a device's
// addresses — the device the address belongs to.
func (s *Snapshot) DeviceNamed(name string) (device, entry model.Device, ok bool) {
	if entry, ok = s.devicesByName[name]; !ok {
		return model.Device{}, model.Device{}, false
	}
	return s.deviceOf(entry), entry, true
}

// deviceOf is the device an entry belongs to: itself, unless it is one
// address of a device's.
func (s *Snapshot) deviceOf(entry model.Device) model.Device {
	if owner, found := s.devicesByName[entry.ParentDevice]; entry.ParentDevice != "" && found {
		return owner
	}
	return entry
}

// RadiusSecretFor selects the longest matching network with a RADIUS key,
// including when the host entry itself only supplies inventory metadata.
func (s *Snapshot) RadiusSecretFor(ip string) string {
	d, _ := s.matchDevice(ip, true)
	if !d.AllowsProtocol("radius") {
		return ""
	}
	return d.RadiusSecret
}

// RadiusBlocked reports an explicit protocol restriction on the sending client.
func (s *Snapshot) RadiusBlocked(ip string) bool {
	d, _ := s.matchDevice(ip, true)
	return !d.AllowsProtocol("radius")
}

func (s *Snapshot) matchDevice(ip string, requireRadiusSecret bool) (model.Device, bool) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return model.Device{}, false
	}
	best, bestBits := -1, -1
	for i, d := range s.devices {
		if (!requireRadiusSecret || d.device.AuthProtocols != nil || d.device.RadiusSecret != "") && d.addr.Contains(addr) && d.prefixBits > bestBits {
			best, bestBits = i, d.prefixBits
		}
	}
	if best < 0 {
		return model.Device{}, false
	}
	return s.devices[best].device, true
}

// DeviceKeys is how a device's connections are opened: its key and, while
// a change of key is under way, the one before it.
type DeviceKeys struct {
	Blocked       bool
	Key, Previous []byte
	// PreviousUntil ends the previous key; zero leaves it to the device
	// switching, or to a hand ending it.
	PreviousUntil time.Time
}

// DeviceKeys are the keys of the device at remote: its own, else those of
// the range it is in — the most specific entry that has a key. An entry
// without a key does not stand in the way of a wider one that has: a
// device entered on its own for its name and groups still takes the key
// of its range. found says whether any entry matched at all.
func (s *Snapshot) DeviceKeys(remote string) (keys DeviceKeys, device string, found bool) {
	addr, err := netip.ParseAddr(remote)
	if err != nil {
		return DeviceKeys{}, "", false
	}
	bestKeyed, bestAny := -1, -1
	keyedBits, anyBits := -1, -1
	for i, d := range s.devices {
		if !d.addr.Contains(addr) {
			continue
		}
		if d.prefixBits > anyBits {
			bestAny, anyBits = i, d.prefixBits
		}
		if (d.device.AuthProtocols != nil || d.device.TacacsKey != "") && d.prefixBits > keyedBits {
			bestKeyed, keyedBits = i, d.prefixBits
		}
	}
	i := bestKeyed
	if i < 0 {
		i = bestAny
	}
	if i < 0 {
		return DeviceKeys{}, "", false
	}
	d := s.devices[i].device
	if !d.AllowsProtocol("tacacs") {
		return DeviceKeys{Blocked: true}, d.Name, true
	}
	keys.Key = []byte(d.TacacsKey)
	if info := d.TacacsKeyInfo; info != nil && info.Rotation != nil && info.Rotation.Previous != "" {
		keys.Previous, keys.PreviousUntil = []byte(info.Rotation.Previous), info.Rotation.PreviousUntil
	}
	return keys, d.Name, true
}

// Manager hands out the current snapshot behind an atomic pointer.
type Manager struct {
	cur atomic.Pointer[Snapshot]
	// Rehash, when set, is handed to every snapshot's local identity
	// provider: on a successful login whose hash uses outdated argon2
	// parameters the provider re-derives the hash with the current ones
	// and this callback swaps it in (lazy migration — no password resets
	// when the hashing cost model changes).
	Rehash func(username, oldHash, newHash string)
}

// A change to one event's deadline invalidates only that portal's previous
// tickets. Removing or extending the deadline must never revive old grants.
type portalDeadline struct {
	until    *time.Time
	revision uint64
}

func (s *Snapshot) PortalDeadlineRevision(path string) uint64 {
	return s.portalDeadlines[path].revision
}

// Load builds a new snapshot and swaps it in.
func (m *Manager) Load(version int64, cfg model.Config) error {
	s, err := Build(version, cfg)
	if err != nil {
		return err
	}
	if cfg.Portal != nil && (cfg.Portal.GatewayEnabled || cfg.Portal.Enabled) {
		inputs := cfg
		inputs.PortalPage, inputs.LogTargets = nil, nil
		// Cosmetic edits do not change access rights.
		network := *cfg.Portal
		network.Portals = slices.Clone(network.Portals)
		previous := m.cur.Load()
		s.portalDeadlines = make(map[string]portalDeadline, len(network.Portals)+1)
		recordDeadline := func(v *model.PortalSettings) {
			var old portalDeadline
			if previous != nil {
				old = previous.portalDeadlines[v.PortalPath]
			}
			if (old.until == nil) != (v.AccessUntil == nil) || (old.until != nil && !old.until.Equal(*v.AccessUntil)) {
				old.revision++
			}
			old.until = v.AccessUntil
			s.portalDeadlines[v.PortalPath] = old
			v.AccessUntil = nil
		}
		recordDeadline(&network)
		network.Appearance, network.Description, network.PortalName = nil, "", ""
		for i := range network.Portals {
			v := &network.Portals[i]
			recordDeadline(v)
			v.Appearance, v.Description, v.PortalName = nil, "", ""
		}
		inputs.Portal = &network
		// Passes are checked individually at every grant. Issuing a new
		// visitor credential must not disconnect unrelated visitors.
		if cfg.Site != nil {
			site := *cfg.Site
			site.PortalPasses = nil
			inputs.Site = &site
		}
		// Exclude the TACACS-only command and shell profiles. Preserve all
		// identity, device, policy, credential and site inputs by default.
		inputs.CommandSets, inputs.TacacsProfiles = nil, nil
		hash := sha256.New()
		if err := json.NewEncoder(hash).Encode(inputs); err != nil {
			return fmt.Errorf("snapshot: portal inputs: %w", err)
		}
		hash.Sum(s.portalInputs[:0])
		if previous != nil && previous.portalInputs == s.portalInputs {
			s.PortalVersion = previous.PortalVersion
		}
	}
	if m.Rehash != nil && s.Users != nil {
		s.Users.SetRehash(m.Rehash)
	}
	m.cur.Store(s)
	return nil
}

// Get returns the current snapshot. A Manager that never loaded yields a
// deny-all snapshot (no users, no policies).
func (m *Manager) Get() *Snapshot {
	if s := m.cur.Load(); s != nil {
		return s
	}
	s, _ := Build(0, model.Config{})
	return s
}

// orderedSource is one link in the lookup chain: a directory source, or
// the local user store ("local").
type orderedSource struct {
	name  string
	local bool
	src   checker
}

// checker is what a directory source does on the request path —
// identity.LDAP, or a stand-in in tests.
type checker interface {
	Check(ctx context.Context, username, password string) ([]string, identity.Outcome)
	CheckCertificate(ctx context.Context, username string) ([]string, identity.Outcome)
	Lookup(ctx context.Context, username string) (dn string, groups []string, ok bool, err error)
	Health() []identity.Health
}

// siteIdentity is the source chain a site configures for itself
// (docs/design-distributed.md, section 6); nil when it has none, or is
// not a site node.
func siteIdentity(cfg model.Config) *model.SiteIdentity {
	if cfg.Site == nil {
		return nil
	}
	return cfg.Site.Identity
}

// siteChain is the chain named by the site's settings, in the order
// given and nothing else: a site decides which sources its nodes ask, and
// whether the local store is among them. Names that are no source are
// dropped and returned, to be warned about.
func siteChain(cfg model.Config, id *model.SiteIdentity) (chain []orderedSource, missing []string) {
	byName := map[string]checker{}
	for _, src := range cfg.IdentitySources {
		if src.Type == "ldap" || src.Type == "ad" {
			byName[src.Name] = identity.NewSnapshotLDAP(src, cfg.Site != nil)
		}
	}
	seen := map[string]bool{}
	for _, name := range id.Chain {
		if name == "" || seen[name] {
			continue
		}
		if name == "local" {
			chain, seen[name] = append(chain, orderedSource{name: "local", local: true}), true
		} else if src, ok := byName[name]; ok {
			chain, seen[name] = append(chain, orderedSource{name: name, src: src}), true
		} else {
			missing = append(missing, name)
		}
	}
	return chain, missing
}

// defaultBudget bounds a site's chain when the site names none.
const defaultBudget = 3 * time.Second

// siteBudget is how long the whole chain of a site may take.
func siteBudget(id *model.SiteIdentity) time.Duration {
	if id.BudgetMS <= 0 {
		return defaultBudget
	}
	return time.Duration(id.BudgetMS) * time.Millisecond
}

// orderedSources builds the full authentication chain from the active
// sequence: "local" addresses the built-in user store like any other
// source, so its position (and absence) is an explicit operator choice.
// Unlisted sources keep their configured order after the listed ones.
func orderedSources(cfg model.Config) []orderedSource {
	byName := map[string]*identity.LDAP{}
	for _, src := range cfg.IdentitySources {
		if src.Type == "ldap" || src.Type == "ad" {
			byName[src.Name] = identity.NewSnapshotLDAP(src, cfg.Site != nil)
		}
	}
	var chain []orderedSource
	seen := map[string]bool{}
	if seq := cfg.ActiveIdentitySequence(); seq != nil {
		for _, name := range seq.Sources {
			if name == "" || seen[name] {
				continue
			}
			if name == "local" {
				chain = append(chain, orderedSource{name: "local", local: true})
				seen[name] = true
			} else if src, ok := byName[name]; ok {
				chain = append(chain, orderedSource{name: name, src: src})
				seen[name] = true
			}
		}
	}
	// Everything not listed keeps the historic order: local first, then
	// the configured LDAP sources.
	if !seen["local"] {
		chain = append(chain, orderedSource{name: "local", local: true})
		seen["local"] = true
	}
	for _, src := range cfg.IdentitySources {
		if (src.Type == "ldap" || src.Type == "ad") && !seen[src.Name] {
			chain = append(chain, orderedSource{name: src.Name, src: byName[src.Name]})
		}
	}
	return chain
}

// orderedLDAPS keeps the legacy LDAP-only view (profiling, tests).
func orderedLDAPS(cfg model.Config) []*identity.LDAP {
	var out []*identity.LDAP
	for _, s := range orderedSources(cfg) {
		if l, ok := s.src.(*identity.LDAP); ok {
			out = append(out, l)
		}
	}
	return out
}

// newSyslog builds the snapshot's collector fan-out.
func newSyslog(cfg model.Config) *syslog.Forwarder {
	f := &syslog.Forwarder{}
	ts := make([]syslog.Target, 0, len(cfg.LogTargets))
	for _, lt := range cfg.LogTargets {
		ts = append(ts, syslog.Target{
			Name: lt.Name, Host: lt.Host, Port: lt.Port,
			Transport: lt.Transport, Severity: lt.Severity, Enabled: lt.Enabled,
		})
	}
	f.Update(ts)
	return f
}

// NewDirectory builds just the identity chain (local store + ordered
// sources). The management-plane login uses it to authenticate
// administrators against the same sources as the network path.
func NewDirectory(cfg model.Config) *Directory {
	dir := &Directory{
		factors: make(map[string]map[string]string), byMAC: map[string]model.Endpoint{},
		groupZone: map[string]*time.Location{}, zoneCache: map[string]*time.Location{},
	}
	dir.limits = make(map[string]map[string]model.DirectoryUser)
	if cfg.Portal != nil {
		for _, src := range cfg.IdentitySources {
			if cfg.Portal.HasGuestGroup(src.DefaultGroups) {
				if dir.guestSources == nil {
					dir.guestSources = make(map[string]bool)
				}
				dir.guestSources[src.Name] = true
			}
		}
		for _, profile := range append([]model.PortalSettings{*cfg.Portal}, cfg.Portal.Portals...) {
			for _, ref := range profile.SponsorDirectory {
				if dir.sponsorSources == nil {
					dir.sponsorSources = make(map[string]bool)
				}
				dir.sponsorSources[ref.Source] = true
			}
		}
	}
	for _, u := range cfg.DirectoryUsers {
		if !u.Disabled && u.ExpiresAt == nil {
			continue
		}
		if dir.limits[u.Source] == nil {
			dir.limits[u.Source] = map[string]model.DirectoryUser{}
		}
		dir.limits[u.Source][u.Principal] = u
	}
	for _, f := range cfg.ManagedFactors {
		if dir.factors[f.Source] == nil {
			dir.factors[f.Source] = map[string]string{}
		}
		secret := f.Secret
		if secret == "" {
			secret = model.MFAUnavailable
		}
		dir.factors[f.Source][f.Principal] = secret
	}
	localUsers := append([]model.User(nil), cfg.Users...)
	for i := range localUsers {
		u := &localUsers[i]
		u.MFASecret = dir.Factor("local", u.Username, u.MFASecret)
	}
	dir.local = identity.NewLocal(localUsers)
	// Parse every zone the configuration names once, so the request path
	// only looks zones up.
	cache := func(name string) *time.Location {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil
		}
		if loc, ok := dir.zoneCache[name]; ok {
			return loc
		}
		loc := LoadZone(name)
		dir.zoneCache[name] = loc // nil for an unusable name
		return loc
	}
	dir.userGroups = make(map[string]bool, len(cfg.UserGroups))
	for _, g := range cfg.UserGroups {
		dir.userGroups[g.Name] = true
		if loc := cache(g.TZ); loc != nil {
			dir.groupZone[g.Name] = loc
		}
	}
	for _, u := range cfg.Users {
		cache(u.TZ)
	}
	for _, ep := range cfg.Endpoints {
		dir.byMAC[NormalizeMAC(ep.MAC)] = ep
	}
	dir.order = orderedSources(cfg)
	// A site with a chain of its own asks exactly the sources it names
	// (docs/design-distributed.md, section 6), within one time budget,
	// and skips a source that keeps being unreachable.
	if id := siteIdentity(cfg); id != nil {
		if chain, missing := siteChain(cfg, id); len(chain) > 0 {
			for _, s := range chain {
				if l, ok := s.src.(*identity.LDAP); ok {
					l.EnableBreaker()
				}
			}
			dir.order, dir.budget = chain, siteBudget(id)
			for _, name := range missing {
				dir.Warnings = append(dir.Warnings,
					fmt.Sprintf("the site's source chain names %q, which is not an identity source; it is left out", name))
			}
		}
	}
	for _, s := range dir.order {
		if l, ok := s.src.(*identity.LDAP); ok {
			dir.ldaps = append(dir.ldaps, l)
		}
	}
	return dir
}
