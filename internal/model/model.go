// Package model defines the configuration data model shared by the TACACS+
// daemon, the auth-sidecar and the admin-api (docs/design.md section 5.1).
// Types are plain data: loading, validation and evaluation live in the
// store, snapshot and policy packages.
package model

import (
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var localUsername = regexp.MustCompile(`^[a-zA-Z0-9_.@-]{1,64}$`)

func ValidLocalUsername(name string) bool { return localUsername.MatchString(name) }

// User is one authenticatable principal.
type User struct {
	Email     string     `json:"email,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Username  string     `json:"username"`
	FullName  string     `json:"full_name,omitempty"`
	Groups    []string   `json:"groups,omitempty"`
	Hash      string     `json:"hash"` // argon2id PHC string
	// NTHash is the optional hex NT hash credential mirror enabling
	// MS-CHAPv2 (docs/design.md section 4.2); empty disables it.
	NTHash string `json:"nt_hash,omitempty"`
	// MFASecret is the optional base32 TOTP secret enabling the second
	// factor (docs/design.md section 4.5). Envelope encryption arrives
	// with the M4 security pass; interactive ASCII login asks for the
	// code, PAP is rejected for MFA users.
	MFASecret string `json:"mfa_secret,omitempty"`
	Disabled  bool   `json:"disabled,omitempty"`
	// TZ is the optional IANA time zone the user works in (Asia/Shanghai).
	// Time ranges set to the user's zone (TimeZoneUser) are evaluated in
	// it; empty inherits the zone of the first of the user's groups that
	// sets one.
	TZ string `json:"tz,omitempty"`
}

// UserGroup is one platform user group as the engine sees it. Membership
// itself lives on the user (User.Groups).
type UserGroup struct {
	Name        string `json:"name"`
	Parent      string `json:"parent,omitempty"`
	Description string `json:"description,omitempty"`
	// TZ is the optional IANA time zone shared by the group's members; a
	// member without a zone of their own inherits it.
	TZ string `json:"tz,omitempty"`
}

// IdentitySource is one external directory (docs/design.md section 4.2).
// Users resolve live at authentication time; local users always win.
type IdentitySource struct {
	Type string `json:"type"` // ldap
	Name string `json:"name"`
	URL  string `json:"url"` // ldap://host:389 or ldaps://host:636
	// BindDN/BindPassword is the service account used to search for users.
	BindDN       string `json:"bind_dn"`
	BindPassword string `json:"bind_password,omitempty"`
	BaseDN       string `json:"base_dn"`
	// UserFilter locates the user entry, %s is the username.
	UserFilter string `json:"user_filter"` // e.g. (uid=%s)
	// GroupMap translates memberOf DNs and AD OU subtrees to platform groups. Unmapped
	// DNs are dropped; DefaultGroups always apply.
	GroupMap         map[string][]string `json:"group_map,omitempty"`
	ExpectedGroupMap map[string][]string `json:"-"`
	DefaultGroups    []string            `json:"default_groups,omitempty"`
	StartTLS         bool                `json:"start_tls,omitempty"`
	// Deprecated: output compatibility for older consumers. Never used to select the protocol.
	AllowInsecureBind bool `json:"allow_insecure_bind,omitempty"`
	// CACert is an optional PEM CA certificate used to verify the
	// server's TLS certificate (LDAPS or StartTLS). Empty keeps the
	// system trust store, which works for internal CAs already trusted
	// by the host.
	CACert string `json:"ca_cert,omitempty"`
	// Servers are the other places the same directory answers: the
	// domain's controllers at the other sites (docs/design-distributed.md,
	// section 6.4). Each says which site it is local to. A site's nodes ask
	// their own site's servers first, then the source's own address, then
	// the other sites' — one identity source for a domain that has a
	// controller in each site.
	Servers []IdentityServer `json:"servers,omitempty"`
}

// ProbeUser is the name under which the platform has a device send a
// test login once its key was changed there (internal/devmgmt): there is
// no such account, so the login is bound to be refused. It stays in the
// authentication log — it did happen — but it is nobody's failure: it is
// left out of failure counts, rates and alerts.
const ProbeUser = "hc-probe"

// KeyInfo is what is known about a device's key besides its value.
type KeyInfo struct {
	// SetAt is when the key was set; zero when it was set before this was
	// kept track of.
	SetAt time.Time `json:"set_at,omitzero"`
	// Rotation is a change under way, if any.
	Rotation *KeyRotation `json:"rotation,omitempty"`
}

// KeyRotation is a change of key under way. A device's key cannot be
// changed on the platform alone — the device has to be given the new one
// too — so for TACACS+ the key before the current one stays accepted
// while the device is moved over. It is dropped once the device has been
// seen with the new one and the new one is known to be saved; at
// PreviousUntil when the compliance policy sets one (zero: no end but the
// device switching, or a hand ending it). RADIUS takes one secret per
// device, so its change takes effect at once and there is nothing here
// for it.
type KeyRotation struct {
	Previous      string    `json:"previous,omitempty"`
	PreviousUntil time.Time `json:"previous_until,omitzero"`
	// SwitchedAt is when the device was first seen with the new key; zero
	// until then.
	SwitchedAt time.Time `json:"switched_at,omitzero"`
	// SavedAt is when the device's startup configuration was confirmed to
	// hold the new key. The previous key is dropped only after that: an
	// unsaved change would come back as the old key after a restart.
	SavedAt time.Time `json:"saved_at,omitzero"`
	// Error is why the last attempt to write the key into the device
	// failed, if it did; Attempts counts them; TriedAt is when the last
	// one was.
	Error    string    `json:"error,omitempty"`
	Attempts int       `json:"attempts,omitempty"`
	TriedAt  time.Time `json:"tried_at,omitzero"`
}

// DeviceManagement is how the platform logs in to a device.
type DeviceManagement struct {
	// Address is where the device is reached; empty: the device's own
	// address, when that is a single one.
	Address string `json:"address,omitempty"`
	// Port is the SSH port; 22 when empty.
	Port int `json:"port,omitempty"`
	// Platform is the device's: ios, nxos, asa or huawei. Found out at
	// the first login when empty.
	Platform string `json:"platform,omitempty"`
	// Profile names the account to log in with (a management profile).
	Profile string `json:"profile,omitempty"`
	// HostKey is the device's SSH host key as it was accepted on first
	// contact. A key that changes after that is refused: the platform is
	// about to write a configuration, and must know whose.
	HostKey string `json:"host_key,omitempty"`
	// Servers are the TACACS+ servers the device is configured with, in the
	// order it has them — the first is the one it goes to first, the rest
	// are its backups. The platform reads them off the device each time it
	// logs in to it; they are the device's own, not a setting every device
	// shares: one device's backup is another's primary.
	Servers []DeviceServer `json:"servers,omitempty"`
}

// DeviceServer is one TACACS+ server a device is configured with.
type DeviceServer struct {
	Address string `json:"address"`
	// Ours: it is the platform's own — one of the addresses the platform is
	// reached at — and so holds the device's key.
	Ours bool `json:"ours"`
	// Marked: an administrator said whether it is the platform's; that
	// stands over what is found out.
	Marked bool `json:"marked,omitempty"`
	// Entered: an administrator entered it, for a device whose configuration
	// the platform cannot read. The others were read off the device, and
	// leave the list when the device no longer has them.
	Entered bool `json:"entered,omitempty"`
}

// IdentityServer is one more place an identity source answers.
type IdentityServer struct {
	Name string `json:"name"`
	URL  string `json:"url"`
	// Site is the site this server is local to; empty: nobody's in
	// particular, and it comes after a site's own.
	Site string `json:"site,omitempty"`
}

// ServersFor is how the given site reaches the source, in the order to
// try: the site's own servers, then the source's own address and the
// servers of no site, then the other sites'. A site that is none ("")
// gets the source's own address first.
func (src IdentitySource) ServersFor(site string) []IdentityServer {
	var own, common, others []IdentityServer
	for _, s := range src.Servers {
		if s.URL == "" || s.URL == src.URL {
			continue
		}
		switch {
		case site != "" && s.Site == site:
			own = append(own, s)
		case s.Site == "":
			common = append(common, s)
		default:
			others = append(others, s)
		}
	}
	out := make([]IdentityServer, 0, 1+len(src.Servers))
	out = append(out, own...)
	if src.URL != "" {
		out = append(out, IdentityServer{Name: src.Name, URL: src.URL})
	}
	out = append(out, common...)
	return append(out, others...)
}

// AllowsProtocol preserves key and network inheritance for legacy inventory entries.
func (d Device) AllowsProtocol(protocol string) bool {
	return d.AuthProtocols == nil || slices.Contains(d.AuthProtocols, protocol)
}

// Device is one AAA client (switch, router, firewall...), identified by
// source IP. IP may be a CIDR; the snapshot resolves longest-prefix first.
type Device struct {
	AddressDescription string   `json:"address_description,omitempty"`
	AuthProtocols      []string `json:"auth_protocols,omitempty"`
	ParentDevice       string   `json:"parent_device,omitempty"`
	VDOM               string   `json:"vdom,omitempty"`
	Site               string   `json:"site,omitempty"` // Inventory ownership, independent of the node handling AAA.
	Name               string   `json:"name"`
	IP                 string   `json:"ip"`
	Groups             []string `json:"groups,omitempty"`
	// RadiusSecret is the RADIUS shared secret rendered into clients.conf
	// (docs/design.md section 3.3).
	RadiusSecret string `json:"radius_secret,omitempty"`
	// TacacsKey is this device's TACACS+ key. A device is served only with
	// a key of its own or of the range it is in: an entry may be a CIDR,
	// and the most specific entry that has a key wins (docs/design.md
	// section 3.3). Keys are not shared by a site or by a group; devices
	// that must share one are entered as a range.
	TacacsKey string `json:"tacacs_key,omitempty"`
	// TacacsKeyInfo and RadiusSecretInfo say when the keys were set and,
	// for TACACS+, about a change under way.
	TacacsKeyInfo    *KeyInfo `json:"tacacs_key_info,omitempty"`
	RadiusSecretInfo *KeyInfo `json:"radius_secret_info,omitempty"`
	// Management is how the platform itself logs in to the device, to
	// change its key for it. Without it the key is changed by hand.
	Management *DeviceManagement `json:"management,omitempty"`
	// Vendor selects the av-pair mapping template: cisco (default),
	// huawei, juniper. Determines how authorization replies are rendered
	// for platform-specific attributes.
	Vendor string `json:"vendor,omitempty"`
}

// CommandRule is one entry of a command set. Deny entries always win over
// permit entries regardless of order; among permits, the first match
// applies; no match falls back to the set's default action.
type CommandRule struct {
	Action  string `json:"action"` // permit | deny
	Pattern string `json:"pattern"`
	Comment string `json:"comment,omitempty"`
}

// CommandSet is a reusable named command ACL (the "command black/white
// list" lifted out of policies so it can be shared and tested alone).
type CommandSet struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// DefaultAction applies when no entry matches: permit or deny.
	DefaultAction string        `json:"default_action"` // permit | deny
	Entries       []CommandRule `json:"entries"`
	// Builtin marks the sets seeded at startup for out-of-the-box use.
	// They can be edited like any other set but not deleted; seeding
	// never overwrites an existing row, so edits stick.
	Builtin bool `json:"builtin,omitempty"`
	// Platform names the vendor OS the entries are written for
	// ("cisco-ios", "cisco-nxos", "cisco-asa", "huawei-vrp"); empty means
	// the set mixes vendors (handy for fleets of mixed hardware).
	Platform string `json:"platform,omitempty"`
}

// TacacsProfile is a reusable TACACS+ authorization outcome for device
// administration: privilege, command set, timeouts, extra av-pairs.
type TacacsProfile struct {
	Name           string `json:"name"`
	Description    string `json:"description,omitempty"`
	PrivLvl        *int   `json:"priv_lvl,omitempty"`
	CommandSet     string `json:"command_set,omitempty"`
	IdleTimeout    string `json:"idle_timeout,omitempty"`
	SessionTimeout string `json:"session_timeout,omitempty"`
	// Args are extra attribute pairs appended to the authorization reply,
	// e.g. "idletime=10". One is the profile's word to the engine rather
	// than to the device: "nxos-role=network-admin" has an NX-OS session
	// come in as network-admin instead of network-operator.
	Args []string `json:"args,omitempty"`
	// EnablePassword is the shared enable-mode secret. Empty means the
	// user's own login password doubles as the enable password (the
	// common Cisco IOS pattern).
	EnablePassword string `json:"enable_password,omitempty"`
	// Builtin marks the profiles seeded at startup (per-vendor admin
	// templates). Editable but not deletable; seeding never overwrites.
	Builtin bool `json:"builtin,omitempty"`
}

// RadiusProfile is a reusable RADIUS authorization outcome for network
// access: VLAN, session limits, filter. The RADIUS domain owns it; no
// command concepts belong here.
type RadiusProfile struct {
	Name             string                 `json:"name"`
	Description      string                 `json:"description,omitempty"`
	VLAN             string                 `json:"vlan,omitempty"`
	SessionTimeout   string                 `json:"session_timeout,omitempty"`
	FilterID         string                 `json:"filter_id,omitempty"`
	VendorAttributes RadiusVendorAttributes `json:"vendor_attributes,omitempty"`
	RadiusNetworkGrant
}

// TimeRange is a reusable named weekly window (survives reuse across
// policies, e.g. "business-hours").
type TimeRange struct {
	Name     string   `json:"name"`
	Weekdays []string `json:"weekdays,omitempty"` // mon..sun; empty = all
	Start    string   `json:"start"`
	End      string   `json:"end"`
	TZ       string   `json:"tz,omitempty"` // as TimeWindow.TZ
}

// TimeZoneUser as a TimeWindow.TZ means "the requesting user's time zone":
// the zone set on the user, else that of the first of the user's groups
// that sets one. A request whose user has no zone does not match such a
// window — it is never evaluated in some default zone.
const TimeZoneUser = "@user"

// Policy is one ordered authorization rule: first match wins
// (docs/design.md section 4.3).
type Policy struct {
	Name     string  `json:"name"`
	Priority int     `json:"priority"` // lower runs first
	Enabled  bool    `json:"enabled"`
	Match    Match   `json:"match"`
	Allow    bool    `json:"allow"`
	Outputs  Outputs `json:"outputs"`
}

// Match selects which requests a policy applies to. Every non-empty field
// must match (AND); inside a field any entry matches (OR); empty means
// wildcard.
type Match struct {
	TacacsDevices  []string `json:"tacacs_devices,omitempty"`
	TacacsPlatform string   `json:"tacacs_platform,omitempty"`
	UserGroups     []string `json:"user_groups,omitempty"`
	EndpointGroups []string `json:"endpoint_groups,omitempty"`
	Usernames      []string `json:"usernames,omitempty"`
	DeviceGroups   []string `json:"device_groups,omitempty"`
	Devices        []string `json:"devices,omitempty"`
	// DeviceIPs matches the request source address (IP or CIDR) directly,
	// so policies can target unregistered or whole subnets without a
	// device entry.
	DeviceIPs []string    `json:"device_ips,omitempty"`
	Protocol  string      `json:"protocol,omitempty"` // "" | tacacs | radius
	Time      *TimeWindow `json:"time,omitempty"`     // inline window
	// TimeRangeRef references a named TimeRange; when set it wins over
	// the inline window.
	TimeRangeRef string `json:"time_range,omitempty"`
	// Rules and Logic are a policy's conditions as separate pieces: each
	// rule is one condition, numbered from 1 in order, and Logic says how
	// they combine — "1 and (2 or 3)", the way EMS writes it. Without a
	// Logic every rule has to hold. The fields above are how policies
	// were stored before and still are when they are one condition of a
	// kind, all required: they stand for such a rule list.
	Rules []Condition `json:"rules,omitempty"`
	Logic string      `json:"logic,omitempty"`
}

// ADGroupRef identifies a direct membership in one directory. Name and Path
// are display labels; the directory DN and source determine authorization.
type ADGroupRef struct {
	Source string `json:"source"`
	DN     string `json:"dn"`
	Name   string `json:"name,omitempty"`
	Path   string `json:"path,omitempty"`
}

// Condition is one rule of a policy's conditions.
type Condition struct {
	// Field is what the rule looks at: usernames, user_groups, endpoint_groups, devices,
	// device_groups, device_ips, ssid, access_point, access_site, access_type, radius_source, radius_method, protocol, time_range or time.
	Field string `json:"field"`
	// Values are what satisfies the rule — any one of them. A time range
	// and the protocol name one; an inline time window is in Time.
	Values   []string     `json:"values,omitempty"`
	ADGroups []ADGroupRef `json:"ad_groups,omitempty"`
	Time     *TimeWindow  `json:"time,omitempty"`
}

// TimeWindow restricts a policy to recurring wall-clock windows, evaluated
// in TZ. End earlier than Start means an overnight window (e.g. 22:00-06:00).
type TimeWindow struct {
	Weekdays []string `json:"weekdays,omitempty"` // mon..sun; empty = all days
	Start    string   `json:"start"`              // HH:MM
	End      string   `json:"end"`                // HH:MM
	// TZ is the IANA name the window is expressed in ("" = UTC), or
	// TimeZoneUser to evaluate it in the requesting user's zone.
	TZ string `json:"tz,omitempty"`
}

// Outputs are the protocol-neutral attributes a matching policy grants;
// the protocol layers map them onto TACACS+ av-pairs or RADIUS attributes.
type Outputs struct {
	// AccessType classifies a matched RADIUS decision for reporting only.
	// It is never a request condition or a RADIUS reply attribute.
	AccessType         string  `json:"access_type,omitempty"`
	MaxWirelessDevices int     `json:"max_wireless_devices,omitempty"`
	MFA                MFAMode `json:"mfa,omitempty"`
	// PrivLvl is the TACACS+ privilege level for shell login. Nil keeps the
	// user-level default of 1.
	PrivLvl *int `json:"priv_lvl,omitempty"`
	// CmdDeny lists regexes; any match denies the command.
	CmdDeny []string `json:"cmd_deny,omitempty"`
	// CmdAllow, when non-empty, switches to allow-list mode: only commands
	// matching one of the regexes run (CmdDeny still wins).
	CmdAllow []string `json:"cmd_allow,omitempty"`
	// Args are extra TACACS+ av-pairs appended to the authorization reply,
	// e.g. "idletime=10".
	Args []string `json:"args,omitempty"`
	// Radius carries RADIUS reply attributes granted on Access-Accept.
	Radius *RadiusAttrs `json:"radius,omitempty"`
	// TacacsProfileRef references a named TacacsProfile (device admin).
	TacacsProfileRef string `json:"tacacs_profile,omitempty"`
	// CommandSet references a named command set directly from the policy.
	// When set it wins over the command set carried by the referenced
	// shell profile (the ISE model: the rule picks the command set).
	CommandSet string `json:"command_set,omitempty"`
	// RadiusProfileRef references a named RadiusProfile (network access).
	RadiusProfileRef string `json:"radius_profile,omitempty"`
}

// RadiusAttrs are the protocol-neutral RADIUS grant attributes; the
// protocol layer maps them onto standard/vendor dictionaries.
type RadiusAttrs struct {
	VLAN             string                 `json:"vlan,omitempty"`
	SessionTimeout   string                 `json:"session_timeout,omitempty"` // seconds
	FilterID         string                 `json:"filter_id,omitempty"`
	VendorAttributes RadiusVendorAttributes `json:"vendor_attributes,omitempty"`
	RadiusNetworkGrant
}

// Config is the full configuration set loaded atomically into a snapshot.
type Config struct {
	MFAProtocols         MFAProtocols         `json:"mfa_protocols,omitempty"`
	DirectoryUsers       []DirectoryUser      `json:"directory_users,omitempty"` // management backup only
	ManagedFactors       []ManagedFactor      `json:"managed_factors,omitempty"`
	AccessPoints         []AccessPoint        `json:"access_points,omitempty"`
	PortalPage           *PortalPage          `json:"portal_page,omitempty"`
	Portal               *PortalSettings      `json:"portal,omitempty"`
	Users                []User               `json:"users"`
	UserGroups           []UserGroup          `json:"user_groups,omitempty"`
	EndpointGroups       []EndpointGroup      `json:"endpoint_groups,omitempty"`
	Devices              []Device             `json:"devices"`
	Policies             []Policy             `json:"policies"`
	IdentitySources      []IdentitySource     `json:"identity_sources,omitempty"`
	CommandSets          []CommandSet         `json:"command_sets,omitempty"`
	TacacsProfiles       []TacacsProfile      `json:"tacacs_profiles,omitempty"`
	RadiusProfiles       []RadiusProfile      `json:"radius_profiles,omitempty"`
	RadiusAccessMappings RadiusAccessMappings `json:"radius_access_mappings,omitempty"`
	RadiusDictionary     RadiusDictionary     `json:"radius_dictionary,omitempty"`
	Endpoints            []Endpoint           `json:"endpoints,omitempty"`
	TimeRanges           []TimeRange          `json:"time_ranges,omitempty"`
	// IdentitySequences are the ordered lookup lists. The one named by
	// IdentityDefault applies; empty falls back to the first sequence,
	// and "local" inside a sequence addresses the built-in user store.
	IdentitySequences []IdentitySequence `json:"identity_sequences,omitempty"`
	// IdentityDefault names the active sequence (settings section
	// "identity"). Empty = first sequence.
	IdentityDefault string `json:"identity_default,omitempty"`
	// LogTargets mirror the management-plane syslog collectors so the
	// daemons forward authentication events from their config snapshots.
	LogTargets []LogTarget `json:"log_targets,omitempty"`
	// Site is what the site a node belongs to configures for itself, as
	// opposed to what every node gets. Only a site node's snapshot carries
	// it (docs/design-distributed.md sections 5 and 6).
	Site *SiteSettings `json:"site,omitempty"`
}

// SiteSettings is a site's own configuration, set on the management node
// and handed to the site's nodes with their snapshot.
type SiteSettings struct {
	RadiusMachine     *RadiusMachineTrust  `json:"radius_machine,omitempty"`
	AccountingTargets []AccountingTarget   `json:"accounting_targets,omitempty"`
	RadiusTTLSPAP     bool                 `json:"radius_ttls_pap,omitempty"`
	RadiusDomains     []RadiusDomain       `json:"radius_domains,omitempty"`
	PortalApps        map[string]PortalApp `json:"portal_apps,omitempty"`
	PortalPasses      []PortalPass         `json:"portal_passes,omitempty"`
	// Identity is the site's own source chain; nil = the one every node
	// uses.
	Identity *SiteIdentity `json:"identity,omitempty"`
}

// SiteIdentity is a site's source chain (docs/design-distributed.md,
// section 6).
type SiteIdentity struct {
	// Chain names the sources in order of preference, the primary first;
	// "local" is the platform's own user store, where it is put.
	Chain []string `json:"chain"`
	// BudgetMS bounds the time the whole chain may take on one login, so
	// that a dead primary cannot outlast the device's patience; 0 = 3000.
	BudgetMS int `json:"budget_ms,omitempty"`
}

// IdentitySequence is an ordered identity lookup list. Entries reference
// identity source names; "local" is accepted and ignored (the local table
// always wins first by design).
type IdentitySequence struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Sources     []string `json:"sources"`
}

// LogTarget is one external syslog collector.
type LogTarget struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport,omitempty"` // udp | tcp
	Severity  string `json:"severity,omitempty"`  // minimum severity
	Enabled   bool   `json:"enabled"`
}

// AcctEvent is one accounting record ready for the writer (docs/design.md
// section 5.2).
type AcctEvent struct {
	Time time.Time `json:"time"`
	Node string    `json:"node"`
	// Site is the site the node belongs to in a distributed deployment;
	// empty on a single node.
	Site     string   `json:"site,omitempty"`
	Protocol string   `json:"protocol"` // tacacs | radius
	NAS      string   `json:"nas_ip,omitempty"`
	Session  uint32   `json:"session"`
	Kind     string   `json:"kind"` // start | stop | update
	Username string   `json:"username"`
	Port     string   `json:"port"`
	RemAddr  string   `json:"rem_addr"`
	Cmd      string   `json:"cmd,omitempty"`
	Args     []string `json:"args,omitempty"`
	// Read-side projection of vendor accounting attributes for audit views.
	Detail    string `json:"-"`
	EventType string `json:"-"`
}

// Event names an accounting record the way an operator reads it. The wire
// kind alone is not enough: a record carrying a command is a command record
// whatever its flags. Start and update both indicate an active session.
func (e AcctEvent) Event() string {
	if e.EventType != "" {
		return e.EventType
	}
	if e.Cmd != "" {
		return "command"
	}
	if e.Kind == "stop" {
		return "session-end"
	}
	return "session-start"
}

// Arg returns the value of the first argument named key ("key=value").
func (e AcctEvent) Arg(key string) string {
	prefix := key + "="
	for _, a := range e.Args {
		if v, ok := strings.CutPrefix(a, prefix); ok {
			return v
		}
	}
	return ""
}

// RadiusAcctEvent is one RADIUS accounting record (Accounting-Request),
// normalized from the attribute set.
type RadiusAcctEvent struct {
	Endpoint      *RadiusEndpointInfo `json:"endpoint,omitempty"`
	Time          time.Time           `json:"time"`
	Node          string              `json:"node"`
	Site          string              `json:"site,omitempty"` // the site the node belongs to; empty on a single node
	NASIP         string              `json:"nas_ip"`
	NASIdentifier string              `json:"nas_identifier,omitempty"`
	Username      string              `json:"username"`
	SessionID     string              `json:"session_id"`
	Status        string              `json:"status"` // start | stop | update
	FramedIP      string              `json:"framed_ip,omitempty"`
	SessionTime   int64               `json:"session_time,omitempty"`
	InputOctets   int64               `json:"input_octets,omitempty"`
	OutputOctets  int64               `json:"output_octets,omitempty"`
	Attrs         map[string]string   `json:"attrs,omitempty"`
}

// Endpoint is one dumb terminal (printer, camera, IoT) authenticated by
// MAC address (MAB) instead of credentials — the endpoint database of the
// RADIUS access domain.
type Endpoint struct {
	DeviceType  string   `json:"device_type,omitempty"`
	MAC         string   `json:"mac"` // normalized aa:bb:cc:dd:ee:ff
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Groups      []string `json:"groups,omitempty"`
	Enabled     bool     `json:"enabled"`
}

// AuthzEvent is one authorization decision: the exec-session grant at
// login or a per-command permit/deny. Destined for the authz logs.
type AuthzEvent struct {
	Time     time.Time `json:"time"`
	Node     string    `json:"node"`
	Site     string    `json:"site,omitempty"`
	Protocol string    `json:"protocol"` // tacacs
	Username string    `json:"username"`
	NASIP    string    `json:"nas_ip"`
	Device   string    `json:"device,omitempty"` // matched device name
	Port     string    `json:"port,omitempty"`
	RemAddr  string    `json:"rem_addr,omitempty"`
	// Kind: exec (session startup) | command.
	Kind string `json:"kind"`
	// Cmd is the full command line for command decisions ("" for exec).
	Cmd string `json:"cmd,omitempty"`
	// Result: permit | deny.
	Result string `json:"result"`
	// Reason names the policy/profile/command set that decided, or the
	// denial cause.
	Reason string `json:"reason,omitempty"`
	Policy string `json:"policy,omitempty"`
	// Detail is what an exec permit granted, as the attribute pairs sent
	// back to the device (priv-lvl, shell role); empty for command
	// decisions, which carry the command itself.
	Detail string `json:"detail,omitempty"`
}

// RadiusEndpointInfo identifies the endpoint observed during network admission.
type RadiusEndpointInfo struct {
	AccessPolicy       string           `json:"access_policy,omitempty"`
	ObservedAccessType string           `json:"observed_access_type,omitempty"`
	AccessType         string           `json:"access_type,omitempty"`
	AccessEvidence     string           `json:"access_evidence,omitempty"`
	DHCP               *DHCPObservation `json:"dhcp,omitempty"`
	Observation        string           `json:"observation,omitempty"`
	MAC                string           `json:"mac,omitempty"`
	Name               string           `json:"name,omitempty"`
	Type               string           `json:"type,omitempty"`
	TypeSource         string           `json:"type_source,omitempty"`
	PortType           string           `json:"port_type,omitempty"`
	SSID               string           `json:"ssid,omitempty"`
	AP                 string           `json:"ap,omitempty"`
	Controller         string           `json:"controller,omitempty"`
	RegisteredAP       string           `json:"registered_ap,omitempty"`
	AccessSite         string           `json:"access_site,omitempty"`
	BSSID              string           `json:"bssid,omitempty"`
	CalledStation      string           `json:"called_station,omitempty"`
	Manufacturer       string           `json:"manufacturer,omitempty"`
	AddressKind        string           `json:"address_kind,omitempty"`
}

// ValidSSID reports whether an SSID can be represented exactly in a text policy.
func ValidSSID(name string) bool {
	return len(name) > 0 && len(name) <= 32 && utf8.ValidString(name) && strings.IndexFunc(name, unicode.IsControl) < 0
}

// AuthEvent is one authentication attempt outcome (success or failure)
// destined for the authn logs.
type AuthEvent struct {
	ClientIP       string              `json:"client_ip,omitempty"`
	ClientIPSource string              `json:"client_ip_source,omitempty"`
	Application    string              `json:"application,omitempty"`
	Endpoint       *RadiusEndpointInfo `json:"endpoint,omitempty"`
	Time           time.Time           `json:"time"`
	Node           string              `json:"node"`
	Site           string              `json:"site,omitempty"`
	Protocol       string              `json:"protocol"` // tacacs | radius
	Username       string              `json:"username"`
	NASIP          string              `json:"nas_ip"`
	Port           string              `json:"port"`
	RemAddr        string              `json:"rem_addr,omitempty"`
	Method         string              `json:"method"` // ascii | pap | mschapv2
	// Result: success | invalid | locked | denied | error | mfa_fail
	Result string `json:"result"`
	Reason string `json:"reason,omitempty"`
	// Source is the identity source that let the user in ("local" for the
	// platform's own store); empty for a refusal, and for events from
	// before sources were told apart.
	Source string `json:"source,omitempty"`
	// KeyUsed is "previous" when the device sent with the key before its
	// current one: it has not been given a new key yet.
	KeyUsed string `json:"key_used,omitempty"`
	// Server is the platform's address the device sent to. It is how the
	// platform knows which of its addresses a device is configured with —
	// and so which entries on the device a new key goes into.
	Server string `json:"server,omitempty"`
}

// ActiveIdentitySequence resolves the sequence named by settings; empty falls
// back to the first configured sequence.
func (cfg Config) ActiveIdentitySequence() *IdentitySequence {
	for i := range cfg.IdentitySequences {
		if cfg.IdentityDefault != "" && cfg.IdentitySequences[i].Name == cfg.IdentityDefault {
			return &cfg.IdentitySequences[i]
		}
	}
	if len(cfg.IdentitySequences) > 0 {
		return &cfg.IdentitySequences[0]
	}
	return nil
}
