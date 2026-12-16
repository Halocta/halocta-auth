package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"

	"halocta/internal/model"
)

// LDAP is one directory identity source (docs/design.md section 4.2): one
// directory — a domain — which may answer at several servers
// (docs/design-distributed.md, section 6.4). They are tried in the order
// given, a site's own first; one that cannot be reached is skipped for a
// while. A server that answers decides: every server of a source holds
// the same users.
// Connections are per-operation on purpose: the snapshot stays immutable
// and the daemon stateless; pooling is a later optimization.
type LDAP struct {
	src          model.IdentitySource
	transportErr error
	servers      []ldapServer
	ouMappings   []ouMapping
	// The diagnostic probe reads its own instance after a failed bind.
	lastBindReason atomic.Value
}

// ldapServer is one place a source answers, with a breaker of its own.
type ldapServer struct {
	name      string
	url       string
	encrypted bool
	tlsFailed atomic.Bool
	breaker   breaker
}

// label is how a server is named in reports: its name, else its address.
func (s *ldapServer) label() string {
	if s.name != "" {
		return s.name
	}
	return s.url
}

// Outcome is how a source answered a password check.
type Outcome int

const (
	// Granted: the password is this user's.
	Granted Outcome = iota
	// NotFound: the source has no such user.
	NotFound
	// Denied: it has the user, and refused the password or the account.
	Denied
	// Unreachable: it could not be asked — no connection, no answer in
	// time, or an error.
	Unreachable
)

func (o Outcome) String() string {
	switch o {
	case Granted:
		return "granted"
	case NotFound:
		return "not found"
	case Denied:
		return "denied"
	default:
		return "unreachable"
	}
}

// connectTimeout bounds establishing a connection; a request on it is
// bounded by what is left of the caller's time (see remaining).
const connectTimeout = 3 * time.Second

// NewLDAP builds the provider. Type "ad" selects the Active Directory
// preset: the login filter defaults to sAMAccountName and bind failures
// are classified with the Win32 sub-code AD returns in the message. The
// servers are the source's own address and the servers of no site, in
// that order — a site's node gets the list already ordered its way, by
// the management node.
func NewLDAP(src model.IdentitySource) *LDAP {
	return newLDAP(src, src.ServersFor(""))
}

// NewSnapshotLDAP keeps the order delivered by the management node. In a
// site snapshot the primary URL is also the first item in the ordered list.
func NewSnapshotLDAP(src model.IdentitySource, siteSnapshot bool) *LDAP {
	if siteSnapshot && len(src.Servers) > 0 && src.Servers[0].URL == src.URL {
		return newLDAP(src, src.Servers)
	}
	return NewLDAP(src)
}

func newLDAP(src model.IdentitySource, servers []model.IdentityServer) *LDAP {
	if src.Type == "" {
		src.Type = "ldap"
	}
	if src.Type == "ad" && src.UserFilter == "" {
		src.UserFilter = DefaultADFilter
	}
	l := &LDAP{src: src, transportErr: src.ValidateDirectoryTransport()}
	if l.IsAD() {
		for key, groups := range src.GroupMap {
			dn, err := ldap.ParseDN(key)
			if err == nil && len(dn.RDNs) > 0 && len(dn.RDNs[0].Attributes) == 1 && strings.EqualFold(dn.RDNs[0].Attributes[0].Type, "ou") {
				l.ouMappings = append(l.ouMappings, ouMapping{dn, groups})
			}
		}
		// Nested OUs take precedence for group order, which also selects the user's time zone.
		slices.SortFunc(l.ouMappings, func(a, b ouMapping) int { return len(b.dn.RDNs) - len(a.dn.RDNs) })
	}
	for _, s := range servers {
		if s.URL != "" {
			l.servers = append(l.servers, ldapServer{name: s.Name, url: s.URL, encrypted: src.UsesDirectoryTLS(s.URL), breaker: breaker{now: time.Now}})
		}
	}
	return l
}

type ouMapping struct {
	dn     *ldap.DN
	groups []string
}

func (l *LDAP) addOUGroups(userDN string, add func(string)) {
	if len(l.ouMappings) == 0 {
		return
	}
	dn, err := ldap.ParseDN(userDN)
	if err != nil {
		return
	}
	for _, m := range l.ouMappings {
		if m.dn.AncestorOfFold(dn) {
			for _, g := range m.groups {
				add(g)
			}
		}
	}
}

// DefaultADFilter locates a user by its sAMAccountName (the "DOMAIN\\alice"
// logon name) on Active Directory.
const DefaultADFilter = "(&(objectClass=user)(sAMAccountName=%s))"

// IsAD reports whether this source is the Active Directory preset.
func (l *LDAP) IsAD() bool { return l.src.Type == "ad" }

// tlsConfig builds the TLS settings for LDAPS and StartTLS. A configured
// CA certificate (PEM) is used to verify the server; without one the
// system trust store applies.
func (l *LDAP) tlsConfig(endpoint string) (*tls.Config, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("identity: invalid LDAP TLS endpoint")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: u.Hostname()}
	if l.src.CACert == "" {
		return cfg, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(l.src.CACert)) {
		return nil, fmt.Errorf("identity: CA certificate for %s is not valid PEM", l.src.Name)
	}
	cfg.RootCAs = pool
	return cfg, nil
}

// remaining is how long the caller can still be kept waiting; false when
// its time is already up. A caller that sets no deadline has all of it.
func remaining(ctx context.Context) (time.Duration, bool) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return connectTimeout, true
	}
	if d := time.Until(deadline); d > 0 {
		return min(d, connectTimeout), true
	}
	return 0, false
}

// directoryConn carries the transport selected for this exact socket.
type directoryConn struct {
	*ldap.Conn
	endpoint         string
	plainBindAllowed bool
	priorFailures    error
}

func (conn *directoryConn) bind(dn, password string) error {
	state, tlsActive := conn.TLSConnectionState()
	if tlsActive {
		if !state.HandshakeComplete || len(state.VerifiedChains) == 0 {
			return errors.New("identity: directory TLS connection is not verified")
		}
	} else if !conn.plainBindAllowed {
		return errors.New("identity: the configured directory connection requires verified LDAPS or StartTLS")
	}
	return conn.Bind(dn, password)
}

// dialServer opens a connection to one server within the caller's time.
func (l *LDAP) dialServer(ctx context.Context, server *ldapServer) (*directoryConn, error) {
	endpoint := server.url
	if l.transportErr != nil {
		return nil, l.transportErr
	}
	u, err := model.ParseDirectoryEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	wait, ok := remaining(ctx)
	if !ok {
		return nil, fmt.Errorf("identity: %s: no time left to reach it", l.src.Name)
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	port := u.Port()
	if port == "" {
		port = "389"
		if u.Scheme == "ldaps" {
			port = "636"
		}
	}
	dialer := net.Dialer{}
	raw, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return nil, fmt.Errorf("identity: dial %s: %w", endpoint, err)
	}
	if !server.encrypted {
		conn := ldap.NewConn(raw, false)
		conn.Start()
		return &directoryConn{Conn: conn, endpoint: endpoint, plainBindAllowed: true}, nil
	}
	failTLS := func(err error) (*directoryConn, error) {
		server.tlsFailed.Store(true)
		raw.Close()
		return nil, fmt.Errorf("%w at %s: %w", errDirectoryTLS, endpoint, err)
	}
	cfg, err := l.tlsConfig(endpoint)
	if err != nil {
		return failTLS(err)
	}
	var conn *ldap.Conn
	if u.Scheme == "ldaps" {
		socket := tls.Client(raw, cfg)
		if err := socket.HandshakeContext(ctx); err != nil {
			return failTLS(err)
		}
		conn = ldap.NewConn(socket, true)
		conn.Start()
	} else {
		deadline, _ := ctx.Deadline()
		if err := raw.SetDeadline(deadline); err != nil {
			return failTLS(err)
		}
		conn = ldap.NewConn(raw, false)
		conn.Start()
		if err := conn.StartTLS(cfg); err != nil {
			conn.Close()
			return failTLS(err)
		}
		if err := raw.SetDeadline(time.Time{}); err != nil {
			conn.Close()
			return failTLS(err)
		}
	}
	server.tlsFailed.Store(false)
	return &directoryConn{Conn: conn, endpoint: endpoint}, nil
}

var errDirectoryTLS = errors.New("directory TLS verification failed")

// Plain standbys may be used when a preferred server is offline. Once a TLS
// handshake fails, only encrypted alternatives are eligible. Keep this true
// while its failed server is skipped by the circuit breaker.
type directoryFallback struct {
	requireTLS bool
}

func (f *directoryFallback) skip(server *ldapServer) bool {
	if server.tlsFailed.Load() {
		f.requireTLS = true
	}
	return f.requireTLS && !server.encrypted
}
func (f *directoryFallback) failed(err error) {
	if errors.Is(err, errDirectoryTLS) {
		f.requireTLS = true
	}
}

// dialAny opens a connection to the first server that answers — for work
// that is not a login (the administrator's connection test, the user
// picker), where no breaker or budget applies.
func (l *LDAP) dialAny(ctx context.Context) (*directoryConn, error) {
	var failures []error
	var fallback directoryFallback
	for i := range l.servers {
		server := &l.servers[i]
		if fallback.skip(server) {
			failures = append(failures, fmt.Errorf("skipped plain LDAP standby %s after TLS verification failed", server.url))
			continue
		}
		conn, e := l.dialServer(ctx, server)
		if e == nil {
			conn.priorFailures = errors.Join(failures...)
			return conn, nil
		}
		failures = append(failures, e)
		fallback.failed(e)
	}
	if len(failures) == 0 {
		return nil, fmt.Errorf("identity: %s has no server", l.src.Name)
	}
	return nil, errors.Join(failures...)
}

// arm bounds the next request on conn by what is left of the caller's
// time, so that neither a request nor the chain it is part of can run past
// what the device waiting for the answer will bear.
func (l *LDAP) arm(conn *directoryConn, ctx context.Context) error {
	wait, ok := remaining(ctx)
	if !ok {
		return fmt.Errorf("identity: %s: no time left for a request", l.src.Name)
	}
	conn.SetTimeout(wait)
	return nil
}

// Name returns the configured source name (for ordered sequences).
func (l *LDAP) Name() string { return l.src.Name }

// Lookup resolves a username to its DN and platform groups via the service
// account. ok is false when the entry does not exist; err when no server
// could be asked.
func (l *LDAP) Lookup(ctx context.Context, username string) (dn string, groups []string, ok bool, err error) {
	dn, groups, _, outcome := l.search(ctx, username, false, nil)
	switch outcome {
	case Unreachable:
		return "", nil, false, fmt.Errorf("identity: %s could not be asked", l.src.Name)
	case Denied:
		return "", nil, false, ErrDirectoryAccount
	case NotFound:
		return "", nil, false, nil
	}
	return dn, groups, true, nil
}

// CheckCertificate resolves a unique, usable identity when the caller has
// already verified possession of a trusted certificate.
func (l *LDAP) CheckCertificate(ctx context.Context, username string) ([]string, Outcome) {
	_, groups, _, outcome := l.search(ctx, username, true, nil)
	return groups, outcome
}

var ErrDirectoryAccount = errors.New("directory account is ambiguous or unavailable")

// search finds the user at the first server that can be asked. It returns
// the server that answered, for the bind that follows to go there first.
func (l *LDAP) search(ctx context.Context, username string, certificate bool, principal *ADPrincipal) (dn string, groups []string, srv *ldapServer, outcome Outcome) {
	var fallback directoryFallback
	for i := range l.servers {
		s := &l.servers[i]
		// Skipped by its breaker: not asked, and so no failure of it —
		// counting it would push the window out with every request, and
		// the probe that closes the breaker would never be let through
		// while logins keep coming.
		if fallback.skip(s) || !s.breaker.allow() {
			continue
		}
		dn, groups, ok, err := l.lookupOn(ctx, s, username, certificate, principal)
		if errors.Is(err, ErrDirectoryAccount) {
			s.breaker.answered()
			return "", nil, s, Denied
		}
		if err != nil {
			fallback.failed(err)
			s.breaker.unreachable()
			continue // it could not be asked: the next server may
		}
		s.breaker.answered()
		if !ok {
			return "", nil, s, NotFound // the directory has no such user
		}
		return dn, groups, s, Granted
	}
	return "", nil, nil, Unreachable
}

// forestSearch searches all naming contexts only when every failover endpoint is a GC.
func (l *LDAP) forestSearch() bool {
	if !l.IsAD() || l.src.BaseDN != "" || len(l.servers) == 0 {
		return false
	}
	for i := range l.servers {
		u, err := url.Parse(l.servers[i].url)
		if err != nil || (u.Port() != "3268" && u.Port() != "3269") {
			return false
		}
	}
	return true
}
func (l *LDAP) searchControls() []ldap.Control {
	if !l.forestSearch() {
		return nil
	}
	// LDAP_SERVER_SEARCH_OPTIONS_OID takes a BER sequence containing the
	// integer 2 (SERVER_SEARCH_FLAG_PHANTOM_ROOT). Require server support.
	return []ldap.Control{ldap.NewControlString(ldap.ControlTypeMicrosoftSearchOptions, true, "\x30\x03\x02\x01\x02")}
}

func (l *LDAP) loginFilter(account string) string {
	filter := l.src.UserFilter
	if l.IsAD() && filter == DefaultADFilter && strings.Contains(account, "@") {
		filter = "(&(objectClass=user)(userPrincipalName=%s))"
	}
	return strings.ReplaceAll(filter, "%s", ldap.EscapeFilter(account))
}

// lookupOn is the lookup at one server.
func (l *LDAP) lookupOn(ctx context.Context, server *ldapServer, username string, certificate bool, principal *ADPrincipal) (dn string, groups []string, ok bool, err error) {
	conn, err := l.dialServer(ctx, server)
	if err != nil {
		return "", nil, false, err
	}
	defer conn.Close()
	if l.src.BindDN != "" {
		if err := l.arm(conn, ctx); err != nil {
			return "", nil, false, err
		}
		if err := conn.bind(l.src.BindDN, l.src.BindPassword); err != nil {
			return "", nil, false, fmt.Errorf("identity: ldap service bind: %w", err)
		}
	}
	account := username
	principalFilter := ""
	if principal != nil && !principal.machine {
		principalFilter = "(sAMAccountName=" + ldap.EscapeFilter(username) + ")"
		if strings.Contains(username, "@") {
			principalFilter = "(userPrincipalName=" + ldap.EscapeFilter(username) + ")"
			if err := l.arm(conn, ctx); err != nil {
				return "", nil, false, err
			}
			found, err := conn.Search(ldap.NewSearchRequest(l.src.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false, "(&(objectClass=user)"+principalFilter+")", []string{"sAMAccountName"}, l.searchControls()))
			if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
				return "", nil, false, ErrDirectoryAccount
			}
			if err != nil {
				return "", nil, false, err
			}
			if len(found.Entries) == 0 {
				return "", nil, false, nil
			}
			if len(found.Entries) != 1 {
				return "", nil, false, ErrDirectoryAccount
			}
			account = found.Entries[0].GetAttributeValue("sAMAccountName")
			if account == "" {
				return "", nil, false, ErrDirectoryAccount
			}
		}
	}
	filter := l.loginFilter(account)
	if principal != nil && principal.machine {
		filter = "(&(objectClass=computer)(dNSHostName=" + ldap.EscapeFilter(username) + "))"
	} else if principal != nil {
		filter = "(&" + filter + principalFilter + ")"
	}
	attributes := []string{"memberOf"}
	if certificate && l.IsAD() {
		attributes = append(attributes, "userAccountControl", "accountExpires")
		if principal != nil {
			attributes = append(attributes, "sAMAccountName", "objectSid", "mail")
		}
	}
	req := ldap.NewSearchRequest(
		l.src.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 10, false,
		filter, attributes, l.searchControls(),
	)
	if err := l.arm(conn, ctx); err != nil {
		return "", nil, false, err
	}
	res, err := conn.Search(req)
	if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
		return "", nil, false, ErrDirectoryAccount
	}
	if err != nil {
		return "", nil, false, fmt.Errorf("identity: ldap search: %w", err)
	}
	if len(res.Entries) == 0 {
		return "", nil, false, nil
	}
	if len(res.Entries) != 1 {
		return "", nil, false, ErrDirectoryAccount
	}
	entry := res.Entries[0]
	if certificate && l.IsAD() && !activeCertificateAccount(entry, time.Now()) {
		return "", nil, false, ErrDirectoryAccount
	}
	if principal != nil {
		principal.MemberOf = entry.GetAttributeValues("memberOf")
		principal.Email = strings.TrimSpace(entry.GetAttributeValue("mail"))
		principal.SAM = entry.GetAttributeValue("sAMAccountName")
		principal.SID = adSID(entry.GetRawAttributeValue("objectSid"))
		if principal.SID == "" || (!principal.machine && !strings.EqualFold(principal.SAM, account) || principal.machine && !strings.HasSuffix(principal.SAM, "$")) {
			return "", nil, false, ErrDirectoryAccount
		}
	}
	seen := map[string]bool{}
	add := func(g string) {
		if g != "" && !seen[g] {
			seen[g] = true
			groups = append(groups, g)
		}
	}
	memberOf := entry.GetAttributeValues("memberOf")
	// AD populates memberOf; plain OpenLDAP does not run the overlay, so
	// fall back to searching the groups that list this user as member.
	if len(memberOf) == 0 {
		greq := ldap.NewSearchRequest(
			l.src.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 50, 10, false,
			"(&(objectClass=groupOfNames)(member="+ldap.EscapeFilter(entry.DN)+"))", []string{"cn"}, l.searchControls())
		if err := l.arm(conn, ctx); err != nil {
			return "", nil, false, err
		}
		gres, err := conn.Search(greq)
		if err != nil {
			return "", nil, false, fmt.Errorf("identity: ldap group search: %w", err)
		}
		for _, ge := range gres.Entries {
			memberOf = append(memberOf, ge.DN)
		}
	}
	for _, dn := range memberOf {
		for _, g := range l.src.GroupMap[dn] {
			add(g)
		}
	}
	l.addOUGroups(entry.DN, add)
	for _, g := range l.src.DefaultGroups {
		add(g)
	}
	return entry.DN, groups, true, nil
}

func activeCertificateAccount(entry *ldap.Entry, now time.Time) bool {
	flags, err := strconv.ParseUint(entry.GetAttributeValue("userAccountControl"), 10, 32)
	if err != nil || flags&0x2 != 0 { // ADS_UF_ACCOUNT_DISABLE
		return false
	}
	expires := entry.GetAttributeValue("accountExpires")
	if expires == "" {
		return true
	}
	ticks, err := strconv.ParseInt(expires, 10, 64)
	if err != nil || ticks < 0 {
		return false
	}
	const secondsToUnixEpoch = 11644473600
	return ticks == 0 || ticks == math.MaxInt64 || ticks > (now.Unix()+secondsToUnixEpoch)*10_000_000
}

// bindAsUser proves the password with a bind as the user, at the server
// that found them, else at the others in turn.
func (l *LDAP) bindAsUser(ctx context.Context, srv *ldapServer, dn, password string) Outcome {
	fallback := directoryFallback{requireTLS: srv.encrypted}
	try := func(s *ldapServer) Outcome {
		conn, err := l.dialServer(ctx, s)
		if err != nil {
			fallback.failed(err)
			return Unreachable
		}
		defer conn.Close()
		if err := l.arm(conn, ctx); err != nil {
			return Unreachable
		}
		if err := conn.bind(dn, password); err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
				// AD folds every logon failure into invalid credentials; the
				// Win32 sub-code in the message tells them apart.
				l.lastBindReason.Store(adBindReason(err.Error()))
				return Denied
			}
			return Unreachable
		}
		return Granted
	}
	if outcome := try(srv); outcome != Unreachable {
		return outcome
	}
	srv.breaker.unreachable()
	for i := range l.servers {
		s := &l.servers[i]
		if s == srv || fallback.skip(s) || !s.breaker.allow() {
			continue
		}
		if outcome := try(s); outcome != Unreachable {
			if outcome == Granted {
				s.breaker.answered()
			}
			return outcome
		}
		s.breaker.unreachable()
	}
	return Unreachable
}

// Check proves the password with an LDAP bind and says how the source
// answered; the user's platform groups come with Granted. It takes no
// longer than the context allows, and a server the breaker is skipping
// is not asked at all.
func (l *LDAP) Check(ctx context.Context, username, password string) ([]string, Outcome) {
	dn, groups, srv, outcome := l.search(ctx, username, false, nil)
	if outcome != Granted {
		return nil, outcome
	}
	return groups, l.bindAsUser(ctx, srv, dn, password)
}

// Verify proves the password with an LDAP bind and returns the user's
// platform groups. Wrong credentials are ok=false, err=nil.
func (l *LDAP) Verify(ctx context.Context, username, password string) (groups []string, ok bool, err error) {
	switch groups, outcome := l.Check(ctx, username, password); outcome {
	case Granted:
		return groups, true, nil
	case Unreachable:
		return nil, false, fmt.Errorf("identity: %s could not be asked", l.src.Name)
	default:
		return nil, false, nil
	}
}

// EnableBreaker has a server that keeps being unreachable skipped for a
// while, instead of being asked — and timing out — on every login.
func (l *LDAP) EnableBreaker() {
	for i := range l.servers {
		l.servers[i].breaker.enable()
	}
}

// Health is how each of the source's servers is doing.
func (l *LDAP) Health() []Health {
	out := make([]Health, 0, len(l.servers))
	for i := range l.servers {
		h := l.servers[i].breaker.health(l.src.Name)
		h.Server = l.servers[i].label()
		out = append(out, h)
	}
	return out
}

// adBindReason maps the "data 52e" style sub-code AD embeds in bind
// errors to a readable reason (empty for a plain wrong password).
func adBindReason(msg string) string {
	i := strings.LastIndex(msg, "data ")
	if i < 0 {
		return ""
	}
	code := strings.TrimSpace(msg[i+5:])
	code = strings.TrimRight(code, ",;.) ")
	switch code {
	case "525":
		return "user not found"
	case "530":
		return "logon hours restriction"
	case "531":
		return "workstation restriction"
	case "532":
		return "password expired"
	case "533":
		return "account disabled"
	case "701":
		return "account expired"
	case "773":
		return "password must change"
	case "775":
		return "account locked"
	case "53":
		return "logon path restricted"
	}
	return "logon rejected (data " + code + ")"
}

// UserEntry is one directory user found by SearchUsers.
type UserEntry struct {
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"display_name,omitempty"`
	Principal   string `json:"principal,omitempty"`
	Username    string `json:"username"`
	DN          string `json:"dn"`
}

// SearchUsers lists users whose login attribute contains the pattern —
// the admin UI's user picker. The source's login filter (%s) becomes a
// substring match.
func (l *LDAP) SearchUsers(ctx context.Context, pattern string, limit int) ([]UserEntry, error) {
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	conn, err := l.dialAny(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if l.src.BindDN != "" {
		if err := conn.bind(l.src.BindDN, l.src.BindPassword); err != nil {
			return nil, fmt.Errorf("identity: ldap service bind: %w", err)
		}
	}
	filter := strings.ReplaceAll(l.src.UserFilter, "%s", "*"+ldap.EscapeFilter(pattern)+"*")
	req := ldap.NewSearchRequest(
		l.src.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit, 10, false,
		filter, []string{"uid", "sAMAccountName", "userPrincipalName", "displayName", "objectSid", "mail"}, l.searchControls())
	res, err := conn.Search(req)
	if err != nil && !(res != nil && ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded)) {
		return nil, fmt.Errorf("identity: ldap search: %w", err)
	}
	var out []UserEntry
	for _, e := range res.Entries {
		name := e.GetAttributeValue("sAMAccountName")
		if l.forestSearch() && e.GetAttributeValue("userPrincipalName") != "" {
			name = e.GetAttributeValue("userPrincipalName")
		}
		if name == "" {
			name = e.GetAttributeValue("uid")
		}
		if name != "" {
			out = append(out, UserEntry{Email: e.GetAttributeValue("mail"), Username: name, DN: e.DN, DisplayName: e.GetAttributeValue("displayName"), Principal: adSID(e.GetRawAttributeValue("objectSid"))})
		}
	}
	return out, nil
}

// RoutedAccount resolves one AD principal and optionally verifies its password on
// the server that returned that account. The canonical SAM name goes to winbind.
func (l *LDAP) RoutedAccount(ctx context.Context, name string, password *string) (ADPrincipal, []string, Outcome) {
	if password == nil {
		return l.RoutedAccountWithPassword(ctx, name, nil)
	}
	return l.RoutedAccountWithPassword(ctx, name, func(ADPrincipal, []string) string { return *password })
}

// RoutedAccountWithPassword selects the password for the exact SID and groups found
// by this search, then binds once to the same DN on the same directory server.
func (l *LDAP) RoutedAccountWithPassword(ctx context.Context, name string, passwordFor func(ADPrincipal, []string) string) (ADPrincipal, []string, Outcome) {
	var principal ADPrincipal
	dn, groups, server, outcome := l.search(ctx, name, true, &principal)
	if outcome == Granted && passwordFor != nil {
		password := passwordFor(principal, groups)
		if password == "" {
			return ADPrincipal{}, nil, Denied
		}
		outcome = l.bindAsUser(ctx, server, dn, password)
	}
	return principal, groups, outcome
}

type ADPrincipal struct {
	SAM, SID, Email string
	MemberOf        []string
	machine         bool
}

func (l *LDAP) MachineAccount(ctx context.Context, dns string) (ADPrincipal, []string, Outcome) {
	p := ADPrincipal{machine: true}
	if !l.IsAD() || !model.MachineDNS(dns) {
		return p, nil, Denied
	}
	_, groups, _, outcome := l.search(ctx, dns, true, &p)
	return p, groups, outcome
}

// AD stores the six-byte identifier authority big-endian and each subauthority
// little-endian. Compare this SID with the principal Samba actually resolved.
func adSID(raw []byte) string {
	if len(raw) < 8 || raw[0] != 1 || raw[1] > 15 || len(raw) != 8+4*int(raw[1]) {
		return ""
	}
	var authority uint64
	for _, b := range raw[2:8] {
		authority = authority<<8 | uint64(b)
	}
	var sid strings.Builder
	fmt.Fprintf(&sid, "S-1-%d", authority)
	for i := 8; i < len(raw); i += 4 {
		fmt.Fprintf(&sid, "-%d", binary.LittleEndian.Uint32(raw[i:i+4]))
	}
	return sid.String()
}

// ADRealm derives the DNS domain from DC components of the search base DN.
func ADRealm(base string) string {
	dn, err := ldap.ParseDN(base)
	if err != nil {
		return ""
	}
	var labels []string
	for _, r := range dn.RDNs {
		if len(r.Attributes) == 1 && strings.EqualFold(r.Attributes[0].Type, "dc") {
			labels = append(labels, r.Attributes[0].Value)
		}
	}
	return strings.Join(labels, ".")
}

// JoinUsername returns the account name Samba accepts, including when the
// saved LDAP service account was entered as a distinguished name.
func (l *LDAP) JoinUsername(ctx context.Context) (string, error) {
	if !l.IsAD() || l.src.BindDN == "" || l.src.BindPassword == "" {
		return "", errors.New("AD service credential missing")
	}
	if !strings.Contains(l.src.BindDN, "=") {
		return l.src.BindDN, nil
	}
	conn, err := l.dialAny(ctx)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	if err = l.arm(conn, ctx); err != nil {
		return "", err
	}
	if err = conn.bind(l.src.BindDN, l.src.BindPassword); err != nil {
		return "", err
	}
	if err = l.arm(conn, ctx); err != nil {
		return "", err
	}
	res, err := conn.Search(ldap.NewSearchRequest(l.src.BindDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 3, false, "(objectClass=user)", []string{"sAMAccountName"}, nil))
	if err != nil || len(res.Entries) != 1 {
		return "", errors.New("AD service account lookup failed")
	}
	name := res.Entries[0].GetAttributeValue("sAMAccountName")
	if name == "" {
		return "", errors.New("missing SAM account name")
	}
	return name, nil
}
