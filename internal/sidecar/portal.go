// The browser can prove an identity but cannot choose the network session.
// The RADIUS bridge or an authenticated gateway owns each network binding.
package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"halocta/internal/coa"
	"halocta/internal/model"
	"halocta/internal/policy"
	"halocta/internal/snapshot"
)

type PortalConfig struct {
	Origin       string                `json:"origin"`
	IngressSite  string                `json:"ingress_site"`
	Listen       string                `json:"listen"`
	CertFile     string                `json:"cert_file"`
	KeyFile      string                `json:"key_file"`
	WeComCorp    string                `json:"wecom_corp"`
	WeComAgent   string                `json:"wecom_agent"`
	WeComSecret  string                `json:"wecom_secret"`
	TeamsTenant  string                `json:"teams_tenant"`
	TeamsClient  string                `json:"teams_client"`
	TeamsSecret  string                `json:"teams_secret"`
	SMTPHost     string                `json:"smtp_host"`
	SMTPPort     string                `json:"smtp_port"`
	SMTPFrom     string                `json:"smtp_from"`
	SMTPUser     string                `json:"smtp_user"`
	SMTPPassword string                `json:"smtp_password"`
	Gateways     []PortalGatewayConfig `json:"gateways"`
	ApprovalKey  string                `json:"approval_key"`
	Approvers    []string              `json:"approvers"`
}

type portalKey struct{ nas, mac, session, port, audit, gateway string }
type portalSession struct {
	guest                                             guestRegistration
	deviceGrant                                       model.PortalGrant
	noRemember                                        bool
	deadlineRevision                                  uint64
	deviceOwner                                       [32]byte
	contactVerified                                   bool
	registration                                      map[string]string
	pass                                              guestPassBinding
	applicant, purpose                                string
	approvalMail                                      string
	signupCreated                                     bool
	signupExpiry                                      time.Time
	accountExpiry                                     *time.Time
	submitted                                         time.Time
	otpVerified                                       bool
	key                                               portalKey
	endpoint                                          model.RadiusEndpointInfo
	ssid, accountingID, portalPath, origin            string
	station, device, token, scan                      string
	expires, mailSent                                 time.Time
	version                                           int64
	state, subject, actor, method, source, sponsorSID string
	mail, mailCode, mailPurpose                       string
	mailAttempts                                      int
	clientIP, approvalID, approvalOutcome, policy     string
}
type Portal struct {
	weComTokens  weComTokenCache
	formRates    map[string]portalFormRate
	signups      map[signupKey]guestSignup
	reviewers    map[string]portalReviewer
	webSlots     chan struct{}
	cfg          PortalConfig
	deps         Deps
	mu           sync.Mutex
	sessions     map[portalKey]*portalSession
	tokens       map[string]*portalSession
	flows        map[string]portalFlow
	gateways     map[string]portalGateway
	gatewayLinks map[string]portalGatewayLink
	reauth       func(string, string, string, string, string) error
	sendCode     func(string, string) error
	sendNotice   func(to, subject, body string) error
	noticeSlots  chan struct{}
	noticeRates  map[string]portalFormRate
}

func NewPortal(cfg PortalConfig, d Deps) (*Portal, error) {
	if !model.ValidPortalOrigin(cfg.Origin) {
		return nil, errors.New("portal origin must be an HTTPS origin without a trailing slash")
	}
	if cfg.IngressSite != "" && !model.ValidPortalGatewayID(cfg.IngressSite) {
		return nil, errors.New("invalid portal ingress_site")
	}
	host, _, err := net.SplitHostPort(cfg.Listen)
	if err != nil || (cfg.CertFile == "") != (cfg.KeyFile == "") || (cfg.CertFile == "" && !net.ParseIP(host).IsLoopback()) {
		return nil, errors.New("portal listen requires TLS, or loopback behind an HTTPS reverse proxy")
	}
	d.logins = newRecentLogins()
	p := &Portal{webSlots: make(chan struct{}, 8), cfg: cfg, deps: d, sessions: map[portalKey]*portalSession{}, tokens: map[string]*portalSession{}, flows: map[string]portalFlow{}, reauth: coa.Reauthenticate}
	if err = p.validateProviders(); err != nil {
		return nil, err
	}
	if err = p.configureGateways(); err != nil {
		return nil, err
	}
	p.sendCode = p.deliverMail
	p.sendNotice = p.deliverNotice
	p.noticeSlots = make(chan struct{}, 4)
	p.noticeRates = make(map[string]portalFormRate)
	return p, nil
}
func portalToken() string {
	var b [24]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (p *Portal) routedToken() string {
	token := portalToken()
	if p.cfg.IngressSite != "" {
		return p.cfg.IngressSite + "." + token
	}
	return token
}

func (p *Portal) forget(s *portalSession) {
	delete(p.sessions, s.key)
	delete(p.tokens, s.token)
	delete(p.tokens, s.scan)
}
func (p *Portal) stop(nas, id, audit string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sessions {
		if s.key.gateway == "" && s.key.nas == nas && ((id != "" && (s.key.session == id || s.accountingID == id)) || (audit != "" && s.key.audit == audit)) {
			p.forget(s)
		}
	}
}
func (p *Portal) lookup(token string) (portalSession, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.tokens[token]
	if s == nil {
		return portalSession{}, false
	}
	if !s.validAt(p.deps.Snap.Get(), time.Now()) {
		p.forget(s)
		return portalSession{}, false
	}
	return *s, true
}

func (s portalSession) validAt(snap *snapshot.Snapshot, now time.Time) bool {
	return now.Before(s.expires) && snap.PortalVersion == s.version &&
		snap.PortalDeadlineRevision(s.portalPath) == s.deadlineRevision && s.passValid(snap)
}

func (s *portalSession) startPending(snap *snapshot.Snapshot, profile *model.PortalSettings, now time.Time) {
	s.version, s.deadlineRevision = snap.PortalVersion, snap.PortalDeadlineRevision(profile.PortalPath)
	s.state, s.expires = "pending", now.Add(5*time.Minute)
	if profile.AccessUntil != nil && profile.AccessUntil.Before(s.expires) {
		s.expires = *profile.AccessUntil
	}
}

// A repeated CWA request reuses its ticket. Returning the full preauth
// timeout again would leave the NAS pointing at an expired login URL.
func (s *portalSession) remainingSeconds(now time.Time) int {
	return max(0, int((s.expires.Sub(now)+time.Second-1)/time.Second))
}

func (p *Portal) radius(ctx context.Context, r authRequest, dev model.Device) (int, authResponse) {
	snap := p.deps.Snap.Get()
	d := p.deps
	d.requestEndpoint = endpointInfo(r, snap)
	reject := func(reason string) (int, authResponse) {
		d.logAuth(r.SenderIP, r.NASPort, r.Username, "portal", "denied", reason)
		return 403, authResponse{"error": reason}
	}
	if snap.Portal == nil || !snap.Portal.Enabled || !slices.Contains(dev.Groups, snap.Portal.DeviceGroup) {
		return reject("portal disabled")
	}
	station, e1 := hex.DecodeString(r.StationHex)
	id, e2 := hex.DecodeString(r.SessionHex)
	mac := snapshot.NormalizeMAC(r.Username)
	if ep, ok := snap.Directory.LookupEndpoint(mac); ok && !ep.Enabled {
		return reject("endpoint disabled")
	}
	if snap.RadiusSecretFor(r.SenderIP) == "" || !(dev.Vendor == "cisco" || strings.HasPrefix(dev.Vendor, "cisco-")) || r.NASIP != r.SenderIP || r.Service != "Call-Check" || e1 != nil || e2 != nil || (len(id) == 0 && r.AuditID == "") || len(r.AuditID) > 128 || len(id) > 253 || snapshot.NormalizeMAC(string(station)) != mac {
		return reject("invalid CWA session binding")
	}
	key := portalKey{nas: r.SenderIP, mac: mac, session: string(id), port: r.NASPort, audit: r.AuditID}
	// An audit ID stays consistent when the NAS starts accounting later.
	if key.audit != "" {
		key.session = ""
	}
	var endpoint model.RadiusEndpointInfo
	if d.requestEndpoint != nil {
		endpoint = *d.requestEndpoint
	}
	ssid := endpoint.SSID
	profile := snap.Portal.ForNetwork(dev.Name, ssid, "")
	p.mu.Lock()
	now := time.Now()
	if !profile.OpenAt(now) {
		p.mu.Unlock()
		return reject("portal disabled or expired")
	}
	s := p.sessions[key]
	if s != nil && (!s.validAt(snap, now) || s.ssid != ssid || s.endpoint.RegisteredAP != endpoint.RegisteredAP || s.endpoint.AccessSite != endpoint.AccessSite) {
		p.forget(s)
		s = nil
	}
	fresh := s == nil
	if fresh {
		if len(p.sessions) >= 4096 {
			for _, old := range p.sessions {
				if !old.validAt(snap, now) {
					p.forget(old)
				}
			}
		}
		if len(p.sessions) >= 4096 {
			p.mu.Unlock()
			return reject("portal capacity reached")
		}
		s = &portalSession{key: key, ssid: ssid, portalPath: profile.PortalPath, origin: profile.OriginOr(p.cfg.Origin), endpoint: endpoint,
			station: string(station), device: dev.Name, token: p.routedToken(), scan: p.routedToken()}
		s.startPending(snap, profile, now)
		p.sessions[key] = s
		p.tokens[s.token] = s
		p.tokens[s.scan] = s
	}
	if len(id) > 0 {
		s.accountingID = string(id)
	}
	current := *s
	p.mu.Unlock()
	if fresh {
		current = p.tryResume(ctx, snap, current)
	}
	if current.state == "rejected" {
		return reject("visitor request rejected")
	}
	if current.state == "pending" {
		now := time.Now()
		seconds := current.remainingSeconds(now)
		if profile.AccessUntil != nil {
			seconds = min(seconds, int(profile.AccessUntil.Sub(now)/time.Second))
		}
		if seconds <= 0 {
			return reject("portal expired")
		}
		reply := authResponse{"Session-Timeout": strconv.Itoa(seconds), "Filter-Id": snap.Portal.PreauthACL, "Cisco-AVPair": restReplyValues{Op: ":=", Values: []string{"url-redirect-acl=" + snap.Portal.RedirectACL, "url-redirect=" + current.origin + current.loginPath()}}}
		r.Method = "portal-preauth"
		d.logDecision(r, dev, snap.Version, "", "permit", "Portal preauthorization", reply)
		return 200, reply
	}
	// The NAS accounts for the wire identity, which can be the MAB MAC.
	original := r
	r.Method, r.Username = "portal", current.subject
	reply, decision, err := p.grant(ctx, snap, &current)
	if decision != nil {
		info := portalEndpoint(current.endpoint)
		d.requestEndpoint = reportedEndpoint(&info, decision.PolicyName, decision.Outputs.AccessType)
	}
	denyGrant := func(reason string) (int, authResponse) {
		if decision != nil {
			d.logDecision(r, dev, snap.Version, decision.PolicyName, "deny", reason, nil)
		}
		return reject(reason)
	}
	if err != nil {
		return denyGrant(err.Error())
	}
	if current.deviceGrant.ID != "" {
		if _, err = current.timeout(maps.Clone(reply), current.settings(snap), time.Now()); err != nil {
			return denyGrant(err.Error())
		}
		if decision.PolicyName != current.deviceGrant.Policy || !p.confirmGrant(ctx, snap, &current, true) {
			p.mu.Lock()
			if p.sessions[key] == s && s.deviceGrant.ID == current.deviceGrant.ID {
				p.forget(s)
			}
			p.mu.Unlock()
			return denyGrant("portal device grant expired or unavailable")
		}
	}
	p.mu.Lock()
	now = time.Now()
	if p.sessions[key] != s || s.deviceGrant.ID != current.deviceGrant.ID || (s.state != "reauth" && s.state != "granted") || !s.validAt(p.deps.Snap.Get(), now) || s.actor != current.actor || s.subject != current.subject || s.method != current.method {
		p.mu.Unlock()
		return denyGrant("portal session changed")
	}
	limit, err := current.timeout(reply, current.settings(snap), now)
	if err != nil {
		p.mu.Unlock()
		return denyGrant(err.Error())
	}
	if s.state == "reauth" {
		s.guest = s.guestRegistration()
		s.guest.startedAt, s.policy = now, decision.PolicyName
		s.state = "granted"
		s.deviceGrant = current.deviceGrant
		s.applicant, s.purpose = "", ""
		s.registration = nil
		s.expires = now.Add(time.Duration(limit) * time.Second)
	}
	remaining := min(limit, s.remainingSeconds(now))
	p.mu.Unlock()
	reply["Session-Timeout"] = strconv.Itoa(remaining)
	d.logins.remember(original, d.requestEndpoint, time.Now())
	d.logDecision(r, dev, snap.Version, decision.PolicyName, "permit", "", reply)
	d.logAuthBy(current.method, key.nas, key.port, current.subject, "portal", "success", current.auditDetail())
	return 200, reply
}

func portalTimeout(reply authResponse, limit int) (int, error) {
	limit, ok := takeSessionTimeout(reply, limit)
	if !ok {
		return 0, errors.New("invalid portal session timeout")
	}
	if limit <= 0 {
		return 0, errors.New("portal session expired")
	}
	return limit, nil
}

// Keep the audit reason stable and show visitors an action they can take.
type portalDenial struct {
	reason, advice string
}

func (e portalDenial) Error() string { return e.reason }

var errPortalOTP = portalDenial{"需要有效的验证器动态码", "请重新输入密码，并填写验证器上当前的动态码。"}

func (s portalSession) auditDetail() string {
	detail := fmt.Sprintf("device=%s mac=%s", s.device, s.key.mac)
	if s.portalPath != "" {
		detail += " portal=" + s.portalPath
	}
	if s.method == "self-register" {
		return detail + " self_reported=true"
	}
	if s.pass.username != "" && s.method == "sponsor" {
		detail += " guest_pass=" + s.pass.username
	}
	return detail + " verified_by=" + s.actor
}

// Authentication and policy evaluation run outside the session lock. A
// pending request must still be the one the reviewer saw when we commit it.
func (live *portalSession) canCommit(s portalSession, snap *snapshot.Snapshot, now time.Time) bool {
	return live.state == "pending" && (s.deviceGrant.ID == "" || s.deviceGrant.Version == snap.Version) && live.validAt(snap, now) && live.version == s.version &&
		live.submitted == s.submitted && s.passValid(snap) &&
		(live.pass.username == "" || (s.method == "sponsor" && live.pass == s.pass))
}

func (p *Portal) grant(ctx context.Context, snap *snapshot.Snapshot, s *portalSession) (authResponse, *policy.Result, error) {
	dev, entry, ok := snap.DeviceByIP(s.key.nas)
	if !ok || snap.PortalVersion != s.version || !portalDeviceEnabled(snap.Portal, dev, s.key.gateway != "") {
		return nil, nil, portalDenial{"portal configuration changed", "站点配置已更新。请重新连接访客网络，获取新的申请。"}
	}
	if s.key.gateway != "" && (s.method == "teams" || s.method == "wecom") && !slices.Contains(p.cfg.Approvers, s.actor) {
		return nil, nil, portalDenial{"enterprise approver not allowed", "此企业账号没有访客审批权限。"}
	}
	if !s.passValid(snap) {
		return nil, nil, portalDenial{"guest credential unavailable", "访客账号已失效，请联系接待人。"}
	}
	settings := s.settings(snap)
	if settings == nil || !settings.OpenAt(time.Now()) {
		return nil, nil, portalDenial{"portal disabled", "此门户已停用。"}
	}
	if (s.method == "guest-pass" && (!settings.GuestPass || s.pass.username != s.actor)) ||
		(s.method == "self-register" && settings.GuestRegistration != "self") ||
		((s.method == "signup" || s.method == "signup-login") && (settings.SignupMinutes == 0 || !time.Now().Before(s.signupExpiry))) ||
		(s.method == "sponsor" && s.pass.username == "" && !settings.AllowsGuestApplication()) ||
		(s.method == "sponsor" && s.pass.username != "" && (!settings.SponsoredPass || s.submitted.IsZero())) {
		return nil, nil, portalDenial{"guest method unavailable", "接入方式已更改，请重新连接。"}
	}
	groups := []string{settings.GuestGroup}
	var loc *time.Location
	var bound bool
	account := s.method == "password" || s.method == "byod"
	if account || s.method == "sponsor" {
		if p.deps.locked(s.actor) {
			return nil, nil, portalDenial{"account locked", "该账号暂时无法登录。请稍后重试，或联系管理员。"}
		}
		lookup := snap.Directory.LookupCertificate
		if s.method == "password" {
			lookup = snap.Directory.PortalLogin(settings).LookupCertificate
		} else if s.method == "sponsor" {
			lookup = snap.Directory.LookupSponsor
		}
		user, ok := lookup(ctx, s.actor)
		if !ok || user.Source != s.source || (s.method == "sponsor" && user.SID != s.sponsorSID) {
			return nil, nil, portalDenial{"account unavailable", "该账号暂时无法登录。请重新选择认证方式。"}
		}
		if s.method == "password" && len(settings.LoginGroups) > 0 &&
			(!user.Local || !slices.ContainsFunc(settings.LoginGroups, func(group string) bool { return slices.Contains(user.Groups, group) })) {
			return nil, nil, portalDenial{"portal login group denied", "此账号不在本门户允许登录的用户组中。请联系管理员。"}
		}
		bound = user.MFASecret != ""
		s.noRemember = bound || (account && !user.Local)
		if s.method == "sponsor" && !settings.AllowsSponsor(user.Username, user.Groups, user.Source, user.SID) {
			return nil, nil, portalDenial{"sponsor authorization required", "当前账号没有访客审批权限，请使用已授权的员工账号。"}
		}
		if s.method == "sponsor" && bound && !s.otpVerified {
			return nil, nil, errPortalOTP
		}
		if s.method == "byod" {
			mac, err := net.ParseMAC(s.key.mac)
			if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" ||
				settings.BYODGroup == "" || !slices.Contains(user.Groups, settings.BYODGroup) {
				return nil, nil, portalDenial{"BYOD enrollment denied", "此账号或终端不符合自带设备登记条件。"}
			}
		}
		if account {
			s.accountExpiry = user.ExpiresAt
			groups = user.Groups
			loc = user.Loc
		}
	}
	if loc == nil {
		loc = snap.Directory.Zone("", groups)
	}
	var endpointGroups []string
	if ep, found := snap.Directory.LookupEndpoint(s.key.mac); found {
		if !ep.Enabled {
			return nil, nil, portalDenial{"endpoint disabled", "此终端已停用。"}
		}
		endpointGroups = slices.Clone(ep.Groups)
	}
	if rule, ok := settings.DeviceAccess[s.deviceFlow()]; ok && !slices.Contains(endpointGroups, rule.EndpointGroup) {
		endpointGroups = append(endpointGroups, rule.EndpointGroup)
	}
	decision := snap.Policies.Evaluate(policy.Request{EndpointGroups: endpointGroups, AccessType: "portal", NASPortType: s.endpoint.PortType, SSID: s.ssid, AccessPoint: s.endpoint.RegisteredAP, AccessSite: s.endpoint.AccessSite, Username: s.subject, UserGroups: groups, UserLoc: loc, Device: dev.Name, DeviceEntry: entry.Name, DeviceIP: s.key.nas, DeviceGroups: dev.Groups, Protocol: "radius", Time: time.Now()})
	if !decision.Allowed || (settings.AccessPolicy != "" && settings.AccessPolicy != decision.PolicyName) {
		return nil, &decision, portalDenial{"access policy denied", "当前接入策略未允许这台终端联网。请联系网络管理员，并提供此页的终端 MAC。"}
	}
	mode := snap.MFAProtocols.Effective("radius", decision.Outputs.MFA)
	if mode == model.MFARequired && (!account || !bound) {
		return nil, &decision, portalDenial{"MFA requires an enrolled user login", "此网络要求使用已绑定验证器的账号登录。请使用账号、密码和动态码，或联系管理员。"}
	}
	if mode.NeedsOTP(bound) && !s.otpVerified {
		return nil, &decision, errPortalOTP
	}
	reply, err := radiusReply(decision.Outputs.Radius, dev.Vendor)
	return reply, &decision, err
}

func portalDeviceEnabled(settings *model.PortalSettings, device model.Device, gateway bool) bool {
	if settings == nil {
		return false
	}
	if gateway {
		return settings.AllowsGateway(device)
	}
	return settings.Enabled && slices.Contains(device.Groups, settings.DeviceGroup)
}

func (p *Portal) approve(ctx context.Context, s portalSession, actor, method string) (approvalErr error) {
	s.actor, s.method, s.subject = actor, method, actor
	if method == "sponsor" || method == "signup" || method == "signup-login" || method == "self-register" || method == "guest-pass" || method == "wecom-login" || method == "wechat" || (s.key.gateway != "" && (method == "teams" || method == "wecom" || method == "external")) {
		s.subject = "guest:" + s.key.mac
	}
	snap := p.deps.Snap.Get()
	reply, decision, err := p.grant(ctx, snap, &s)
	if err != nil {
		d := p.deps
		d.requestEndpoint = &s.endpoint
		if decision != nil {
			info := portalEndpoint(s.endpoint)
			d.requestEndpoint = reportedEndpoint(&info, decision.PolicyName, decision.Outputs.AccessType)
			dev, _, _ := snap.DeviceByIP(s.key.nas)
			d.logDecision(authRequest{NASIP: s.key.nas, NASPort: s.key.port, Username: s.subject, Method: "portal-" + method}, dev, snap.Version, decision.PolicyName, "deny", err.Error(), nil)
		}
		if errors.Is(err, errPortalOTP) {
			d.noteFailure(actor)
		}
		if method == "self-register" {
			actor = s.subject
		}
		d.logAuthBy(method, s.key.nas, s.key.port, actor, "portal", "denied", err.Error())
		return err
	}
	if err := p.reserveGrant(ctx, snap, &s, decision.PolicyName, reply); err != nil {
		return err
	}
	if s.deviceGrant.ID != "" {
		defer func() {
			if approvalErr != nil {
				p.cancelGrant(s.deviceGrant)
			}
		}()
	}
	if s.key.gateway != "" {
		return p.approveGateway(s, decision, reply)
	}
	secret := snap.RadiusSecretFor(s.key.nas)
	p.mu.Lock()
	live := p.tokens[s.token]
	if live == nil || !live.canCommit(s, p.deps.Snap.Get(), time.Now()) {
		p.mu.Unlock()
		return portalDenial{"会话已处理或过期", "接入申请已处理或过期。请返回待联网终端查看状态。"}
	}
	if err := p.bindRegistrationLocked(live, s); err != nil {
		p.mu.Unlock()
		return err
	}
	live.pass, live.signupExpiry, live.deviceGrant = s.pass, s.signupExpiry, s.deviceGrant
	if method == "self-register" {
		live.registration = s.registration
	}
	live.otpVerified, live.sponsorSID = s.otpVerified, s.sponsorSID
	live.actor, live.subject, live.method, live.state, live.source = actor, s.subject, method, "reauth", s.source
	p.mu.Unlock()
	err = p.reauth(s.key.nas, secret, s.key.session, s.station, s.key.audit)
	p.mu.Lock()
	if err != nil && live.state != "granted" {
		if p.tokens[s.token] == live {
			live.state = "pending"
			live.method = ""
			live.deviceGrant = model.PortalGrant{}
			if method == "guest-pass" {
				live.pass = guestPassBinding{}
			}
			live.source, live.sponsorSID = "", ""
			live.otpVerified = false
			live.subject = ""
			live.actor = ""
		}
		p.mu.Unlock()
		p.deps.logAuth(s.key.nas, s.key.port, actor, "portal", "error", "CoA reauthentication failed")
		return portalDenial{"接入设备未确认重认证，请重新验证或联系管理员", "接入设备尚未确认放行。请稍后重试，或联系网络管理员。"}
	}
	p.mu.Unlock()
	return nil
}
func (p *Portal) HTTPServer() *http.Server {
	return &http.Server{Addr: p.cfg.Listen, Handler: p.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 25 * time.Second, IdleTimeout: 60 * time.Second}
}
