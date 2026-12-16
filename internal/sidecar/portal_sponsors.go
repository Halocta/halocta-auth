package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"halocta/internal/maildelivery"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/portalpage"
	"halocta/internal/snapshot"
)

func validPortalText(v string, n int) bool {
	return utf8.ValidString(v) && utf8.RuneCountInString(v) <= n &&
		strings.IndexFunc(v, func(c rune) bool { return !unicode.IsPrint(c) }) < 0
}

// A visitor supplies context, never an identity, target device or policy.
// Keep the form in the pending session. Only the name and company may be
// shown in the live guest list after the network confirms access.
func (p *Portal) requestSponsor(w http.ResponseWriter, r *http.Request, s portalSession, token string) {
	settings := s.settings(p.deps.Snap.Get())
	if token != s.token || settings == nil || !settings.AllowsGuestApplication() || s.pass.username != "" {
		p.portalError(w, http.StatusForbidden, "本站点未启用员工审批。")
		return
	}
	if !p.collectRegistration(w, r, &s, "request-sponsor") {
		return
	}
	p.submitApplication(w, r, s, visitorName(s.registration), s.registration["purpose"])
}

// A pass-backed application is created only after verifying the password.
// Keep its salted credential binding, never the supplied password.
func (p *Portal) submitApplication(w http.ResponseWriter, r *http.Request, s portalSession, name, purpose string) {
	p.mu.Lock()
	live := p.tokens[s.token]
	now := time.Now()
	if live == nil || live.state != "pending" || !live.validAt(p.deps.Snap.Get(), now) ||
		!s.passValid(p.deps.Snap.Get()) || (s.pass.username != "" && (live.approvalID != "" || !live.submitted.IsZero())) {
		p.mu.Unlock()
		p.portalError(w, http.StatusGone, "申请已处理或过期。")
		return
	}
	// A retry (including a browser reload) must not change a request a
	// reviewer may already have opened or extend the original expiry.
	if live.submitted.IsZero() {
		live.pass = s.pass
		live.registration = s.registration
		live.contactVerified = s.contactVerified
		live.applicant, live.purpose, live.submitted = name, purpose, now
		if cfg := live.settings(p.deps.Snap.Get()); cfg != nil && cfg.SponsorNotification == "email" {
			p.startApprovalMail(live, cfg)
		}
	}
	p.mu.Unlock()
	http.Redirect(w, r, "/portal/"+s.token+"/approval", http.StatusSeeOther)
}

type portalReviewer struct {
	actor, source, sid, origin string
	version                    int64
	expires                    time.Time
	otpVerified                bool
}

func (p *Portal) allowedPortals(root *model.PortalSettings, u snapshot.Resolved, origin string) map[string]bool {
	allowed := map[string]bool{}
	if root != nil {
		for _, profile := range append([]model.PortalSettings{*root}, root.Portals...) {
			if profile.OpenAt(time.Now()) && canonicalPortalOrigin(profile.OriginOr(p.cfg.Origin)) == canonicalPortalOrigin(origin) &&
				profile.AllowsSponsor(u.Username, u.Groups, u.Source, u.SID) {
				allowed[profile.PortalPath] = true
			}
		}
	}
	return allowed
}

func (p *Portal) reviewerPortals(ctx context.Context, v portalReviewer) map[string]bool {
	snap := p.deps.Snap.Get()
	if snap.Portal == nil || v.version != snap.PortalVersion || !time.Now().Before(v.expires) || p.deps.locked(v.actor) {
		return nil
	}
	u, ok := snap.Directory.LookupSponsor(ctx, v.actor)
	if !ok || u.Source != v.source || u.SID != v.sid || (u.MFASecret != "" && !v.otpVerified) {
		return nil
	}
	return p.allowedPortals(snap.Portal, u, v.origin)
}

func (p *Portal) reviewerAuthorized(ctx context.Context, v portalReviewer) bool {
	return len(p.reviewerPortals(ctx, v)) > 0
}

func (p *Portal) denySponsor(ctx context.Context, s portalSession, actor string) error {
	if !p.reviewerPortals(ctx, portalReviewer{actor: actor, source: s.source, sid: s.sponsorSID, origin: s.origin, version: s.version, expires: s.expires, otpVerified: s.otpVerified})[s.portalPath] {
		return errors.New("请使用有审批权限的员工账号，已绑定验证器时须填写动态码。")
	}
	p.mu.Lock()
	live := p.tokens[s.scan]
	if live == nil || live.state != "pending" || !live.validAt(p.deps.Snap.Get(), time.Now()) || live.submitted != s.submitted {
		p.mu.Unlock()
		return errors.New("接入申请已处理或过期。")
	}
	live.state, live.actor, live.method = "rejected", actor, "sponsor"
	live.applicant, live.purpose = "", ""
	live.registration = nil
	p.mu.Unlock()
	d := p.deps
	d.requestEndpoint = &s.endpoint
	d.logAuthBy("sponsor", s.key.nas, s.key.port, actor, "portal", "denied", "employee rejected guest request")
	return nil
}

// The employee and visitor must see the same deadline. A pre-issued
// account may expire before the original gateway request.
func (s portalSession) approvalMinutes(now time.Time) int {
	expires := s.expires
	if s.pass.username != "" && s.pass.expires.Before(expires) {
		expires = s.pass.expires
	}
	return max(0, int((expires.Sub(now)+time.Minute-1)/time.Minute))
}

func (p *Portal) sponsorRequests(version int64, allowed map[string]bool) []portalpage.PendingRequest {
	now := time.Now()
	p.mu.Lock()
	var pending []portalSession
	for _, s := range p.sessions {
		if allowed[s.portalPath] && s.state == "pending" && !s.submitted.IsZero() && s.version == version && s.validAt(p.deps.Snap.Get(), now) {
			pending = append(pending, *s)
		}
	}
	p.mu.Unlock()
	slices.SortFunc(pending, func(a, b portalSession) int { return a.expires.Compare(b.expires) })
	out := make([]portalpage.PendingRequest, 0, len(pending))
	for _, s := range pending {
		out = append(out, portalpage.PendingRequest{
			VerifiedEmail: s.contactVerified, Registration: s.registration, ID: s.scan, Portal: s.portalPath, Applicant: s.applicant, Purpose: s.purpose, VerifiedPass: s.pass.username != "",
			Device: s.device, MAC: s.key.mac, Minutes: s.approvalMinutes(now),
		})
	}
	return out
}

// Site accounts authenticate at the serving site. A reviewer cookie cannot
// act as an OAuth confirmation, a network grant, or a management session.
func (p *Portal) sponsorInbox(w http.ResponseWriter, r *http.Request) {
	origin := requestPortalOrigin(r)
	if !p.availableOnOrigin(origin, "sponsor") {
		p.portalError(w, http.StatusForbidden, "本站点未启用员工审批。")
		return
	}
	// Reject ambiguous filters rather than falling back to a broader inbox.
	q, err := url.ParseQuery(r.URL.RawQuery)
	portal, item := q.Get("portal"), q.Get("item")
	if err != nil || len(q["site"]) > 1 || q.Has("site") && q.Get("site") != p.cfg.IngressSite ||
		len(q["portal"]) > 1 || q.Has("portal") && !model.ValidPortalSlug(portal) ||
		len(q["item"]) > 1 || q.Has("item") && (len(item) != 64 || strings.Trim(item, "0123456789abcdef") != "") {
		p.portalError(w, http.StatusBadRequest, "审批链接无效，请从门户重新打开待办。")
		return
	}
	path := p.inboxPath(portal, item)
	restrict := func(allowed map[string]bool) {
		if portal != "" {
			for key := range allowed {
				if (model.PortalSettings{PortalPath: key}).Path() != portal {
					delete(allowed, key)
				}
			}
		}
	}
	name := model.PortalReviewerCookieName(p.cfg.IngressSite)
	setCookie := func(id string, seconds int) {
		http.SetCookie(w, &http.Cookie{Name: name, Value: id, Path: "/", MaxAge: seconds, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	}
	view := portalpage.View{Inbox: true, State: "inbox"}
	if portal != "" || item != "" {
		view.AllRequests = p.inboxPath("", "")
		if item != "" && portal != "" {
			view.PortalRequests = p.inboxPath(portal, "")
		}
	}
	render := func() {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = portalpage.Render(w, p.deps.Snap.Get().PortalPage, view)
	}
	var id, action string
	if c, err := r.Cookie(name); err == nil {
		id = c.Value
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 8192)
		if r.ParseForm() != nil {
			p.portalError(w, 400, "表单无效。")
			return
		}
		action = r.PostForm.Get("action")
	}
	p.mu.Lock()
	reviewer, known := p.reviewers[id]
	known = known && reviewer.origin == origin
	if known && (action == "logout" || action == "login") {
		delete(p.reviewers, id)
	}
	p.mu.Unlock()
	if action == "logout" {
		setCookie("", -1)
		http.Redirect(w, r, path, http.StatusSeeOther)
		return
	}
	if action == "login" {
		actor := strings.TrimSpace(r.PostForm.Get("username"))
		snap := p.deps.Snap.Get()
		view.Message = "请核对站点账号、密码和审批权限。已绑定验证器时须填写动态码。"
		if actor == "" || len(actor) > 256 || p.deps.locked(actor) {
			render()
			return
		}
		u, result := snap.Directory.CheckSponsor(r.Context(), actor, r.PostForm.Get("password"))
		mfa := result == snapshot.VerdictGranted && u.MFASecret != "" && otp.Verify(u.MFASecret, r.PostForm.Get("otp"), time.Now())
		if result != snapshot.VerdictGranted || (u.MFASecret != "" && !mfa) {
			if result != snapshot.VerdictUnverifiable {
				p.deps.noteFailure(actor)
			}
			p.deps.logAuth("", "", actor, "portal-sponsor", "invalid", "reviewer credential check failed")
			render()
			return
		}
		allowed := p.allowedPortals(snap.Portal, u, origin)
		restrict(allowed)
		if len(allowed) == 0 {
			p.deps.logAuth("", "", actor, "portal-sponsor", "denied", "sponsor authorization required")
			render()
			return
		}
		id = portalToken()
		now := time.Now()
		p.mu.Lock()
		if p.reviewers == nil {
			p.reviewers = make(map[string]portalReviewer)
		}
		for k, v := range p.reviewers {
			if !now.Before(v.expires) || v.version != snap.PortalVersion {
				delete(p.reviewers, k)
			}
		}
		if len(p.reviewers) >= 1024 {
			p.mu.Unlock()
			p.portalError(w, 429, "审批服务繁忙，请稍后重试。")
			return
		}
		p.reviewers[id] = portalReviewer{actor: actor, source: u.Source, sid: u.SID, origin: origin, version: snap.PortalVersion, expires: now.Add(5 * time.Minute), otpVerified: mfa}
		p.mu.Unlock()
		setCookie(id, 300)
		http.Redirect(w, r, path, http.StatusSeeOther)
		return
	}
	var allowed map[string]bool
	if known {
		allowed = p.reviewerPortals(r.Context(), reviewer)
	}
	if len(allowed) == 0 {
		if id != "" || r.Method == http.MethodPost {
			setCookie("", -1)
			view.Message = "审批登录已过期，请重新登录。"
		}
		render()
		return
	}
	view.Actor = reviewer.actor
	restrict(allowed)
	if len(allowed) == 0 {
		view.Message = "当前账号无法查看此门户的待办。"
		render()
		return
	}
	if r.Method == http.MethodPost {
		ticket := r.PostForm.Get("request")
		s, ok := p.webSession(r, ticket)
		if !ok || !allowed[s.portalPath] || s.scan != ticket || s.submitted.IsZero() || s.version != reviewer.version ||
			s.state != "pending" || item != "" && approvalItem(s.scan) != item {
			view.Message = "申请已处理或过期，请刷新待办。"
		} else {
			s.source, s.sponsorSID, s.otpVerified = reviewer.source, reviewer.sid, reviewer.otpVerified
			switch action {
			case "approve":
				if err := p.approve(r.Context(), s, reviewer.actor, "sponsor"); err != nil {
					view.Message = "站点暂时无法完成授权，请稍后重试。"
					if denied, ok := err.(portalDenial); ok {
						view.Message = denied.advice
					}
				} else {
					view.Notice, view.Message = true, "已批准，等待接入设备确认放行。"
				}
			case "deny":
				if err := p.denySponsor(r.Context(), s, reviewer.actor); err != nil {
					view.Message = err.Error()
				} else {
					view.Notice, view.Message = true, "已拒绝该申请。"
				}
			default:
				p.portalError(w, 400, "请选择批准或拒绝。")
				return
			}
		}
	}
	view.Requests = p.sponsorRequests(reviewer.version, allowed)
	if item != "" {
		view.Requests = slices.DeleteFunc(view.Requests, func(req portalpage.PendingRequest) bool { return approvalItem(req.ID) != item })
		if len(view.Requests) == 0 && view.Message == "" {
			view.Message = "该申请已处理、已过期或不在您的审批范围内。"
		}
	}
	render()
}

// Only the digest travels in email. It is a filter, never a ticket for a
// visitor session, an approval decision, or employee authentication.
func approvalItem(scan string) string {
	sum := sha256.Sum256([]byte(scan))
	return hex.EncodeToString(sum[:])
}

func (p *Portal) inboxPath(portal, item string) string {
	var query []string
	if p.cfg.IngressSite != "" {
		query = append(query, "site="+url.QueryEscape(p.cfg.IngressSite))
	}
	if portal != "" {
		query = append(query, "portal="+url.QueryEscape(portal))
	}
	if item != "" {
		query = append(query, "item="+url.QueryEscape(item))
	}
	if len(query) == 0 {
		return "/portal/sponsors"
	}
	return "/portal/sponsors?" + strings.Join(query, "&")
}

// Caller holds p.mu and has just recorded the first submission. Keep SMTP off
// the guest request path. Saturation only affects the reminder, never review.
func (p *Portal) startApprovalMail(s *portalSession, profile *model.PortalSettings) {
	s.approvalMail = "failed"
	if p.sendNotice == nil || len(profile.Recipients) == 0 || !model.ValidPortalOrigin(s.origin) ||
		s.origin != profile.OriginOr(p.cfg.Origin) || s.portalPath != profile.PortalPath || s.scan == "" {
		return
	}
	select {
	case p.noticeSlots <- struct{}{}:
	default:
		return
	}
	s.approvalMail = "sending"
	link := s.origin + p.inboxPath(profile.Path(), approvalItem(s.scan))
	go p.notifyReviewers(s.token, s.submitted, profile.Recipients, link)
}

func (p *Portal) notifyReviewers(token string, submitted time.Time, recipients []model.PortalRecipient, link string) {
	sent, failed := 0, 0
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		<-p.noticeSlots
		if live := p.tokens[token]; live != nil && live.submitted == submitted && live.state == "pending" {
			switch {
			case sent == 0:
				live.approvalMail = "failed"
			case failed > 0:
				live.approvalMail = "partial"
			default:
				live.approvalMail = "sent"
			}
		}
	}()
	seen := map[string]bool{}
	for _, to := range recipients {
		s, ok := p.lookup(token)
		if !ok || s.state != "pending" || s.submitted != submitted {
			return
		}
		snap := p.deps.Snap.Get()
		profile := s.settings(snap)
		if profile == nil || !profile.OpenAt(time.Now()) || profile.SponsorNotification != "email" ||
			profile.PortalPath != s.portalPath || profile.OriginOr(p.cfg.Origin) != s.origin {
			return
		}
		// The node receives only active, individually assigned addresses.
		// Recheck membership and expiry before each potentially slow delivery.
		// Addresses can change without invalidating pending applications.
		active := slices.ContainsFunc(profile.Recipients, func(current model.PortalRecipient) bool {
			return current.Source == to.Source && current.Principal == to.Principal && current.Address == to.Address &&
				!model.AccessBlocked(false, current.ExpiresAt)
		})
		if !active || !maildelivery.Address(to.Address) ||
			!profile.AllowsSponsor(to.Principal, nil, to.Source, to.Principal) {
			continue
		}
		if to.Source == "local" {
			user, ok := snap.Users.Lookup(to.Principal)
			if !ok || user.Disabled || !profile.AllowsSponsor(user.Username, user.Groups, "local") {
				continue
			}
		}
		key := strings.ToLower(to.Address)
		if seen[key] {
			continue
		}
		seen[key] = true
		if !p.takeNotice(key) || p.sendNotice(to.Address, "访客接入申请待审批", "请登录员工审批待办查看申请。\n"+link) != nil {
			failed++
		} else {
			sent++
		}
	}
}

// Limit both node-wide mail traffic and individual inbox load. Failed SMTP
// attempts count too. No queue or per-visitor address map is retained.
func (p *Portal) takeNotice(address string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for key, b := range p.noticeRates {
		if !now.Before(b.until) {
			delete(p.noticeRates, key)
		}
	}
	if p.noticeRates[""].count >= 60 || p.noticeRates[address].count >= 10 {
		return false
	}
	for _, key := range []string{"", address} {
		b := p.noticeRates[key]
		if b.count == 0 {
			b.until = now.Add(time.Minute)
		}
		b.count++
		p.noticeRates[key] = b
	}
	return true
}
