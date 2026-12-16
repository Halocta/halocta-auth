package sidecar

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"halocta/internal/model"
	"halocta/internal/policy"
)

var portalServiceKey = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

type PortalGatewayConfig struct {
	ID     string `json:"id"`
	NAS    string `json:"nas"`
	Subnet string `json:"subnet"`
	Key    string `json:"key"`
}

type portalGateway struct {
	nas, key string
	subnet   netip.Prefix
}

type portalGatewayLink struct {
	address string
	seen    time.Time
}

func (p *Portal) configureGateways() error {
	if p.cfg.ApprovalKey != "" && !portalServiceKey.MatchString(p.cfg.ApprovalKey) {
		return errors.New("portal approval_key requires at least 32 characters")
	}
	p.gateways = make(map[string]portalGateway, len(p.cfg.Gateways))
	p.gatewayLinks = make(map[string]portalGatewayLink, len(p.cfg.Gateways))
	keys := map[string]bool{p.cfg.ApprovalKey: true}
	for _, cfg := range p.cfg.Gateways {
		nas, validNAS := model.DHCPIPv4(cfg.NAS)
		subnet, err := netip.ParsePrefix(cfg.Subnet)
		if !model.ValidPortalGatewayID(cfg.ID) || !validNAS || err != nil || !subnet.Addr().Is4() ||
			subnet != subnet.Masked() || subnet.Bits() < 1 || subnet.Bits() > 30 ||
			!portalServiceKey.MatchString(cfg.Key) || keys[cfg.Key] {
			return errors.New("invalid portal gateway ID, NAS, IPv4 subnet or key")
		}
		if _, duplicate := p.gateways[cfg.ID]; duplicate {
			return errors.New("duplicate portal gateway ID")
		}
		p.gateways[cfg.ID] = portalGateway{nas: nas.String(), key: cfg.Key, subnet: subnet}
		keys[cfg.Key] = true
	}
	return nil
}

func (p *Portal) Runtime() model.PortalRuntime {
	status := model.PortalRuntime{Origin: p.cfg.Origin, IngressSite: p.cfg.IngressSite}
	snap := p.deps.Snap.Get()
	if snap.Portal == nil {
		return status
	}
	status.GatewayEnabled, status.CWAEnabled = snap.Portal.GatewayEnabled, snap.Portal.Enabled
	status.SponsorEnabled = (status.CWAEnabled || status.GatewayEnabled) && snap.Portal.AnyPortal(model.PortalSettings.HasSponsors)
	if !status.GatewayEnabled {
		return status
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for id, entry := range p.gatewayLinks {
		if now.Sub(entry.seen) > 20*time.Second {
			delete(p.gatewayLinks, id)
			continue
		}
		if dev, _, ok := snap.DeviceByIP(p.gateways[id].nas); ok && portalDeviceEnabled(snap.Portal, dev, true) {
			status.Gateways = append(status.Gateways, model.PortalGatewayLink{ID: id, URL: entry.address})
		}
	}
	slices.SortFunc(status.Gateways, func(a, b model.PortalGatewayLink) int { return strings.Compare(a.ID, b.ID) })
	return status
}

func portalAPIDecode(w http.ResponseWriter, r *http.Request, dest any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if decoder.Decode(dest) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) {
		http.Error(w, "invalid portal request", http.StatusBadRequest)
		return false
	}
	return true
}

func portalAPIResponse(w http.ResponseWriter, code int, result any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(result)
}

func portalServiceAuthenticated(r *http.Request, key string) bool {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && key != "" && subtle.ConstantTimeCompare([]byte(token), []byte(key)) == 1
}

func (p *Portal) gatewayAuthenticated(w http.ResponseWriter, r *http.Request) (portalGateway, bool) {
	gateway := p.gateways[r.PathValue("gateway")]
	if !portalServiceAuthenticated(r, gateway.key) {
		http.Error(w, "gateway authentication required", http.StatusUnauthorized)
		return gateway, false
	}
	snap := p.deps.Snap.Get()
	device, _, ok := snap.DeviceByIP(gateway.nas)
	if !ok || !portalDeviceEnabled(snap.Portal, device, true) {
		http.Error(w, "gateway access is disabled", http.StatusForbidden)
		return gateway, false
	}
	return gateway, true
}

func (p *Portal) startGatewaySession(w http.ResponseWriter, r *http.Request) {
	gateway, ok := p.gatewayAuthenticated(w, r)
	if !ok {
		return
	}
	var request struct {
		IP  string `json:"ip"`
		MAC string `json:"mac"`
	}
	if !portalAPIDecode(w, r, &request) {
		return
	}
	ip, valid := model.DHCPIPv4(request.IP)
	mac, err := net.ParseMAC(request.MAC)
	if !valid || !gateway.subnet.Contains(ip) || ip == gateway.subnet.Addr() || !gateway.subnet.Contains(ip.Next()) ||
		err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		http.Error(w, "invalid guest address", http.StatusBadRequest)
		return
	}
	key := portalKey{nas: gateway.nas, mac: mac.String(), session: ip.String(), gateway: r.PathValue("gateway")}
	snap := p.deps.Snap.Get()
	device, _, enabled := snap.DeviceByIP(gateway.nas)
	if !enabled || !portalDeviceEnabled(snap.Portal, device, true) {
		http.Error(w, "gateway access is disabled", http.StatusForbidden)
		return
	}
	profile := snap.Portal.ForNetwork(device.Name, "", ip.String())
	if endpoint, found := snap.Directory.LookupEndpoint(key.mac); found && !endpoint.Enabled {
		http.Error(w, "endpoint disabled", http.StatusForbidden)
		return
	}

	p.mu.Lock()
	now := time.Now()
	if !profile.OpenAt(now) {
		p.mu.Unlock()
		http.Error(w, "portal disabled or expired", http.StatusForbidden)
		return
	}
	s := p.sessions[key]
	if s != nil && !s.validAt(snap, now) {
		p.forget(s)
		s = nil
	}
	created := s == nil
	if s == nil {
		if len(p.sessions) >= 4096 {
			for _, prior := range p.sessions {
				if !prior.validAt(snap, now) {
					p.forget(prior)
				}
			}
		}
		if len(p.sessions) >= 4096 {
			p.mu.Unlock()
			http.Error(w, "portal capacity reached", http.StatusTooManyRequests)
			return
		}
		s = &portalSession{
			key: key, device: device.Name, portalPath: profile.PortalPath, origin: profile.OriginOr(p.cfg.Origin),
			clientIP: ip.String(), token: p.routedToken(), scan: p.routedToken(),
			endpoint: model.RadiusEndpointInfo{MAC: key.mac},
		}
		s.startPending(snap, profile, now)
		p.sessions[key] = s
		p.tokens[s.token], p.tokens[s.scan] = s, s
	}
	loginURL := s.origin + "/portal/" + s.token
	current := *s
	p.mu.Unlock()
	if created {
		p.tryResume(r.Context(), snap, current)
	}
	portalAPIResponse(w, http.StatusOK, map[string]string{"login_url": loginURL})
}

func (p *Portal) approveGateway(s portalSession, decision *policy.Result, reply authResponse) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	limit, err := s.timeout(reply, s.settings(p.deps.Snap.Get()), now)
	if err != nil || limit <= 0 || len(reply) != 0 {
		return portalDenial{"unsupported gateway access attributes",
			"此接入策略需要访客网关不支持的权限。请联系网络管理员。"}
	}
	live := p.tokens[s.token]
	if live == nil || !live.canCommit(s, p.deps.Snap.Get(), now) {
		return portalDenial{"portal request no longer pending", "这次申请已处理或已过期。"}
	}
	if err := p.bindRegistrationLocked(live, s); err != nil {
		return err
	}
	live.pass, live.signupExpiry = s.pass, s.signupExpiry
	live.deviceGrant, live.otpVerified, live.sponsorSID = s.deviceGrant, s.otpVerified, s.sponsorSID
	live.accountExpiry = s.accountExpiry
	info := portalEndpoint(s.endpoint)
	live.endpoint = *reportedEndpoint(&info, decision.PolicyName, decision.Outputs.AccessType)
	live.actor, live.subject, live.method, live.source = s.actor, s.subject, s.method, s.source
	live.applicant, live.purpose = "", ""
	live.guest = s.guestRegistration()
	live.registration = nil
	live.state, live.expires, live.policy = "reauth", now.Add(time.Duration(limit)*time.Second), decision.PolicyName
	if s.method == "external" {
		live.approvalOutcome = "approve"
	}
	return nil
}

type portalGatewayGrant struct {
	ID      string    `json:"id"`
	IP      string    `json:"ip"`
	MAC     string    `json:"mac"`
	Expires time.Time `json:"expires_at"`
	Applied bool      `json:"applied"`
	// The UniFi adapter has a minimum of one whole minute. It checks this
	// separate policy ceiling before attempting its one-minute provisional ACL.
	AccessUntil *time.Time `json:"access_until,omitempty"`
}

func gatewayGrant(s *portalSession) portalGatewayGrant {
	out := portalGatewayGrant{ID: s.token, IP: s.clientIP, MAC: s.key.mac, Expires: s.expires, Applied: s.state == "granted"}
	g := s.deviceGrant
	if g.ID == "" {
		return out
	}
	if g.State == "active" && g.ExpiresAt.Before(out.Expires) {
		out.Expires = g.ExpiresAt
	}
	if !out.Applied {
		provisional := g.ExpiresAt
		if g.State == "active" {
			provisional = time.Now().Add(45 * time.Second)
		}
		if provisional.Before(out.Expires) {
			limit := out.Expires
			out.AccessUntil = &limit
			out.Expires = provisional
		}
	}
	return out
}

func (p *Portal) gatewayGrants(w http.ResponseWriter, r *http.Request) {
	gateway, ok := p.gatewayAuthenticated(w, r)
	if !ok {
		return
	}
	id, snap, now := r.PathValue("gateway"), p.deps.Snap.Get(), time.Now()
	grants := make([]portalGatewayGrant, 0)
	var managed []portalSession
	entryURL := r.Header.Get("X-Halocta-Gateway-Entry")
	entryIP, validEntry := model.PortalGatewayAddress(entryURL)
	p.mu.Lock()
	if validEntry && gateway.subnet.Contains(entryIP) && entryIP != gateway.subnet.Addr() && gateway.subnet.Contains(entryIP.Next()) {
		p.gatewayLinks[id] = portalGatewayLink{address: entryURL, seen: now}
	}
	for _, s := range p.sessions {
		if s.key.gateway == id && s.validAt(snap, now) && (s.state == "reauth" || s.state == "granted") {
			if s.deviceGrant.ID == "" {
				grants = append(grants, gatewayGrant(s))
			} else {
				managed = append(managed, *s)
			}
		}
	}
	p.mu.Unlock()
	if len(managed) > 0 {
		// Keep the poll within the adapter's five-second HTTP deadline.
		// Never hold the session mutex across a management request.
		ctx, cancel := context.WithTimeout(r.Context(), 3500*time.Millisecond)
		defer cancel()
		checked := make([]bool, len(managed))
		workers := min(16, len(managed))
		var wg sync.WaitGroup
		for start := range workers {
			wg.Go(func() {
				for i := start; i < len(managed) && ctx.Err() == nil; i += workers {
					checked[i] = p.confirmGrant(ctx, snap, &managed[i], false)
				}
			})
		}
		wg.Wait()
		p.mu.Lock()
		current, now := p.deps.Snap.Get(), time.Now()
		for i, s := range managed {
			live := p.tokens[s.token]
			if live == nil || live.deviceGrant.ID != s.deviceGrant.ID || current.Version != snap.Version ||
				!live.validAt(current, now) || (live.state != "reauth" && live.state != "granted") {
				continue
			}
			if !checked[i] || !now.Before(s.deviceGrant.ExpiresAt) {
				// An old poll cannot discard a newer acknowledgement.
				if ctx.Err() == nil && s.state == live.state && s.deviceGrant.State == live.deviceGrant.State {
					p.forget(live)
				}
				continue
			}
			grants = append(grants, gatewayGrant(live))
		}
		p.mu.Unlock()
	}
	portalAPIResponse(w, http.StatusOK, map[string]any{"grants": grants})
}

func (p *Portal) acknowledgeGatewayGrant(w http.ResponseWriter, r *http.Request) {
	if _, ok := p.gatewayAuthenticated(w, r); !ok {
		return
	}
	p.mu.Lock()
	snap := p.deps.Snap.Get()
	s := p.tokens[r.PathValue("grant")]
	if s == nil || r.PathValue("grant") != s.token || s.key.gateway != r.PathValue("gateway") ||
		!s.validAt(snap, time.Now()) ||
		(s.state != "reauth" && s.state != "granted") {
		p.mu.Unlock()
		http.Error(w, "grant unavailable", http.StatusConflict)
		return
	}
	if s.deviceGrant.ID != "" {
		current := *s
		p.mu.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 3500*time.Millisecond)
		defer cancel()
		// Verify policy at the actual handoff, then activate exactly this
		// reservation. A repeated ACK checks the existing grant without renewal.
		reply, decision, err := p.grant(ctx, snap, &current)
		valid := err == nil && decision.PolicyName == current.policy
		if valid {
			_, err = current.timeout(reply, current.settings(snap), time.Now())
			valid = err == nil && len(reply) == 0 && p.confirmGrant(ctx, snap, &current, true) && current.deviceGrant.State == "active"
		}
		p.mu.Lock()
		latest, now := p.deps.Snap.Get(), time.Now()
		if !valid || p.tokens[current.token] != s || current.deviceGrant.ID != s.deviceGrant.ID ||
			latest.Version != snap.Version || !s.validAt(latest, now) || !now.Before(current.deviceGrant.ExpiresAt) ||
			(s.state != "reauth" && s.state != "granted") {
			p.mu.Unlock()
			http.Error(w, "grant unavailable", http.StatusConflict)
			return
		}
		s.deviceGrant = current.deviceGrant
		if s.deviceGrant.ExpiresAt.Before(s.expires) {
			s.expires = s.deviceGrant.ExpiresAt
		}
	}
	fresh := s.state == "reauth"
	if fresh {
		s.guest.startedAt = time.Now()
	}
	s.state = "granted"
	approved := *s
	p.mu.Unlock()
	if fresh {
		d := p.deps
		d.requestEndpoint = &approved.endpoint
		req := authRequest{NASIP: approved.key.nas, Username: approved.subject, Method: "portal"}
		dev, _, _ := snap.DeviceByIP(approved.key.nas)
		d.logDecision(req, dev, snap.Version, approved.policy, "permit", "", nil)
		d.logAuthBy(approved.method, approved.key.nas, "", approved.subject, "portal", "success", approved.auditDetail())
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *Portal) externalApprovalEnabled() bool {
	settings := p.deps.Snap.Get().Portal
	return settings != nil && settings.GatewayEnabled && settings.AnyPortal(func(v model.PortalSettings) bool { return v.ExternalApproval }) && p.cfg.ApprovalKey != ""
}

func (p *Portal) approvalAuthenticated(w http.ResponseWriter, r *http.Request) bool {
	if !portalServiceAuthenticated(r, p.cfg.ApprovalKey) {
		http.Error(w, "approval system authentication required", http.StatusUnauthorized)
		return false
	}
	if !p.externalApprovalEnabled() {
		http.Error(w, "external approval is disabled", http.StatusForbidden)
		return false
	}
	return true
}

func (p *Portal) pendingApprovals(w http.ResponseWriter, r *http.Request) {
	if !p.approvalAuthenticated(w, r) {
		return
	}
	type request struct {
		ID      string    `json:"id"`
		Gateway string    `json:"gateway"`
		Device  string    `json:"device"`
		MAC     string    `json:"mac"`
		Expires time.Time `json:"expires_at"`
	}
	pending := make([]request, 0)
	snap, now := p.deps.Snap.Get(), time.Now()
	p.mu.Lock()
	for _, s := range p.sessions {
		if s.approvalID != "" && s.state == "pending" && s.validAt(snap, now) {
			pending = append(pending, request{s.approvalID, s.key.gateway, s.device, s.key.mac, s.expires})
		}
	}
	p.mu.Unlock()
	portalAPIResponse(w, http.StatusOK, map[string]any{"requests": pending})
}

func (p *Portal) decideApproval(w http.ResponseWriter, r *http.Request) {
	if !p.approvalAuthenticated(w, r) {
		return
	}
	var choice struct {
		Decision string `json:"decision"`
		Approver string `json:"approver"`
	}
	if !portalAPIDecode(w, r, &choice) {
		return
	}
	actor := strings.TrimSpace(choice.Approver)
	if (choice.Decision != "approve" && choice.Decision != "deny") || actor == "" || len(actor) > 128 ||
		strings.IndexFunc(actor, func(c rune) bool { return !unicode.IsPrint(c) }) >= 0 {
		http.Error(w, "invalid approval decision", http.StatusBadRequest)
		return
	}
	actor = "external:" + actor
	id, snap, now := r.PathValue("approval"), p.deps.Snap.Get(), time.Now()
	p.mu.Lock()
	var s *portalSession
	for _, candidate := range p.sessions {
		if candidate.approvalID == id && candidate.validAt(snap, now) {
			s = candidate
			break
		}
	}
	if s == nil {
		p.mu.Unlock()
		http.Error(w, "approval request expired", http.StatusNotFound)
		return
	}
	if s.state != "pending" {
		sameDecision := s.approvalOutcome == choice.Decision && s.actor == actor
		p.mu.Unlock()
		if sameDecision {
			w.WriteHeader(http.StatusNoContent)
		} else {
			http.Error(w, "approval already decided", http.StatusConflict)
		}
		return
	}
	if choice.Decision == "deny" {
		s.actor, s.approvalOutcome, s.state = actor, "deny", "rejected"
		rejected := *s
		p.mu.Unlock()
		d := p.deps
		d.requestEndpoint = &rejected.endpoint
		d.logAuthBy("external", rejected.key.nas, "", actor, "portal", "denied", "external approval denied")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	pending := *s
	p.mu.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if err := p.approve(ctx, pending, actor, "external"); err != nil {
		http.Error(w, "approval could not be applied", http.StatusConflict)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *Portal) gatewayRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /portal/api/gateways/{gateway}/sessions", p.startGatewaySession)
	mux.HandleFunc("GET /portal/api/gateways/{gateway}/grants", p.gatewayGrants)
	mux.HandleFunc("PUT /portal/api/gateways/{gateway}/grants/{grant}", p.acknowledgeGatewayGrant)
	mux.HandleFunc("GET /portal/api/approvals", p.pendingApprovals)
	mux.HandleFunc("PUT /portal/api/approvals/{approval}", p.decideApproval)
}

func (p *Portal) gatewayApprovers(s portalSession, method string) bool {
	c, ok := p.sessionApplications(s)
	if !ok {
		return false
	}
	prefix := "wecom:" + c.WeComCorp + ":"
	if method == "teams" {
		prefix = "entra:" + strings.ToLower(c.TeamsTenant) + ":"
	}
	return slices.ContainsFunc(p.cfg.Approvers, func(id string) bool {
		return strings.HasPrefix(id, prefix) && len(id) > len(prefix)
	})
}
