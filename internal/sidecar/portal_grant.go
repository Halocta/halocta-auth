package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/netip"
	"time"

	"halocta/internal/model"
	"halocta/internal/snapshot"
)

var errPortalGrant = portalDenial{"device authorization unavailable", "暂时无法确认这台设备的接入授权。请重新连接或联系管理员。"}

func (s portalSession) deviceFlow() string {
	if s.pass.username != "" {
		return ""
	}
	switch s.method {
	case "sponsor", "self-register":
		return "registration"
	case "password", "byod":
		return s.method
	case "signup", "signup-login":
		return "signup"
	}
	return ""
}

// The access point, not the browser, supplies these properties. A new
// accounting ID or DHCP address can reuse the grant on the same network.
func (p *Portal) binding(s portalSession, profile *model.PortalSettings, version int64) model.PortalGrant {
	var subnet string
	if s.key.gateway != "" {
		subnet = p.gateways[s.key.gateway].subnet.String()
		// One gateway may cover several independently assigned subnets.
		ip, _ := netip.ParseAddr(s.clientIP)
		bits := -1
		for _, network := range profile.SourceNetworks {
			if prefix, err := netip.ParsePrefix(network); err == nil && prefix.Contains(ip) && prefix.Bits() > bits {
				subnet = p.gateways[s.key.gateway].subnet.String() + "/" + prefix.Masked().String()
				bits = prefix.Bits()
			}
		}
	}
	wire, _ := json.Marshal([]string{s.device, s.key.nas, s.ssid, s.endpoint.AccessSite, s.endpoint.RegisteredAP, s.endpoint.PortType, s.key.gateway, subnet})
	digest := sha256.Sum256(wire)
	return model.PortalGrant{Portal: profile.Path(), MAC: s.key.mac, Network: hex.EncodeToString(digest[:]), Version: version}
}

func (p *Portal) requestGrant(ctx context.Context, action string, g model.PortalGrant) (model.PortalGrant, error) {
	if p.deps.PortalGrants == nil {
		return model.PortalGrant{}, errPortalGrant
	}
	req := model.PortalGrantRequest{Action: action, Grant: g}
	result, err := p.deps.PortalGrants.PortalGrant(ctx, req)
	if err == nil && !result.Allowed && result.Reason == "portal device limit" {
		return model.PortalGrant{}, portalDenial{"portal device limit", "已达到此门户的设备上限。请等待现有授权到期，或联系管理员撤销授权。"}
	}
	if err != nil || !result.Allowed || result.Grant == nil || !matchesPortalGrant(req, *result.Grant) || !time.Now().Before(result.Grant.ExpiresAt) {
		return model.PortalGrant{}, errPortalGrant
	}
	return *result.Grant, nil
}

func (p *Portal) reserveGrant(ctx context.Context, snap *snapshot.Snapshot, s *portalSession, policyName string, reply authResponse) error {
	settings := s.settings(snap)
	if settings == nil {
		return errPortalGrant
	}
	flow := s.deviceFlow()
	rule, ok := settings.DeviceAccess[flow]
	if !ok {
		return nil
	}
	if _, err := s.timeout(maps.Clone(reply), settings, time.Now()); err != nil {
		return err
	}
	g := p.binding(*s, settings, snap.Version)
	var id [16]byte
	rand.Read(id[:])
	g.ID = hex.EncodeToString(id[:])
	g.Flow, g.Method, g.Actor, g.Subject, g.Source, g.SponsorSID = flow, s.method, s.actor, s.subject, s.source, s.sponsorSID
	if s.method == "self-register" {
		g.Actor = g.Subject
	}
	g.Policy, g.EndpointGroup, g.Minutes, g.RememberMinutes = policyName, rule.EndpointGroup, rule.Minutes, rule.RememberMinutes
	g.LimitUntil = s.accountExpiry
	if flow == "signup" {
		g.LimitUntil = &s.signupExpiry
	}
	if s.noRemember || flow == "signup" {
		g.RememberMinutes = 0
	}
	owner, limit, err := s.registrationOwner(settings)
	if err != nil {
		return err
	}
	if limit > 0 {
		g.Owner = hex.EncodeToString(owner[:])
		g.DeviceLimit = limit
	}
	confirmed, err := p.requestGrant(ctx, "reserve", g)
	if err != nil {
		return err
	}
	if confirmed.State != "reserved" || !sameDeviceApproval(g, confirmed) {
		p.cancelGrant(confirmed)
		return errPortalGrant
	}
	s.deviceGrant = confirmed
	return nil
}

func sameDeviceApproval(a, b model.PortalGrant) bool {
	return a.Method == b.Method && a.Flow == b.Flow && a.Subject == b.Subject &&
		a.Actor == b.Actor && a.Source == b.Source && a.SponsorSID == b.SponsorSID &&
		a.EndpointGroup == b.EndpointGroup && a.Policy == b.Policy && a.Owner == b.Owner &&
		a.DeviceLimit == b.DeviceLimit && b.Minutes > 0 && b.Minutes <= a.Minutes &&
		b.RememberMinutes >= 0 && b.RememberMinutes <= min(a.RememberMinutes, b.Minutes)
}

func (p *Portal) cancelGrant(g model.PortalGrant) {
	if g.State != "reserved" || p.deps.PortalGrants == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// A failed rollback still times out at the coordinator. Reservations
	// cannot be used to reconnect.
	_, _ = p.deps.PortalGrants.PortalGrant(ctx, model.PortalGrantRequest{Action: "cancel", Grant: g})
}

func (p *Portal) confirmGrant(ctx context.Context, snap *snapshot.Snapshot, s *portalSession, activate bool) bool {
	profile := s.settings(snap)
	if profile == nil {
		return false
	}
	old := s.deviceGrant
	rule, managed := profile.DeviceAccess[s.deviceFlow()]
	if !managed {
		return old.ID == ""
	}
	if old.ID == "" || !s.validAt(snap, time.Now()) || old.EndpointGroup != rule.EndpointGroup || old.Flow != s.deviceFlow() {
		return false
	}
	key := p.binding(*s, profile, snap.Version)
	key.ID = old.ID
	action := "check"
	if activate && old.State == "reserved" {
		action = "activate"
	}
	updated, err := p.requestGrant(ctx, action, key)
	if err != nil || !sameDeviceApproval(old, updated) || old.State == "active" && updated.State != "active" || p.deps.Snap.Get().Version != snap.Version {
		return false
	}
	s.deviceGrant = updated
	return true
}

// Called once for a fresh NAS/gateway session. A miss, denied account,
// pending MFA, unavailable coordinator or changed policy leaves it pending.
func (p *Portal) tryResume(ctx context.Context, snap *snapshot.Snapshot, s portalSession) portalSession {
	original := s
	settings := s.settings(snap)
	if settings == nil || !settings.OpenAt(time.Now()) || !hasRememberedDevices(settings) {
		return original
	}
	g, err := p.requestGrant(ctx, "lookup", p.binding(s, settings, snap.Version))
	if err != nil || !time.Now().Before(g.RememberUntil) || g.RememberUntil.After(g.ExpiresAt) || g.Flow == "signup" || g.Actor == "" {
		return original
	}
	rule, ok := settings.DeviceAccess[g.Flow]
	if !ok || g.EndpointGroup != rule.EndpointGroup || g.RememberMinutes <= 0 || g.RememberMinutes > min(rule.RememberMinutes, g.Minutes) || g.Minutes > rule.Minutes {
		return original
	}
	s.method, s.actor, s.subject, s.source, s.sponsorSID = g.Method, g.Actor, g.Subject, g.Source, g.SponsorSID
	expected := "guest:" + s.key.mac
	if g.Method == "password" || g.Method == "byod" {
		if g.Source != "local" {
			return original
		}
		expected = g.Actor
	}
	if s.deviceFlow() != g.Flow || expected != g.Subject || (s.method == "self-register" && s.actor != expected) {
		return original
	}
	s.deviceGrant = g
	reply, decision, err := p.grant(ctx, snap, &s)
	if err != nil || s.noRemember || decision.PolicyName != g.Policy || p.deps.Snap.Get().Version != g.Version || !time.Now().Before(g.RememberUntil) {
		return original
	}
	if s.key.gateway != "" {
		if err := p.approveGateway(s, decision, reply); err != nil {
			return original
		}
		return s
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	live := p.tokens[s.token]
	if live == nil || !live.canCommit(s, p.deps.Snap.Get(), time.Now()) || p.bindRegistrationLocked(live, s) != nil {
		return original
	}
	live.actor, live.method, live.subject, live.source, live.sponsorSID = s.actor, s.method, s.subject, s.source, s.sponsorSID
	live.deviceGrant, live.state = g, "reauth"
	return *live
}

func hasRememberedDevices(settings *model.PortalSettings) bool {
	for _, rule := range settings.DeviceAccess {
		if rule.RememberMinutes > 0 {
			return true
		}
	}
	return false
}
