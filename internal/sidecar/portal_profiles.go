package sidecar

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"halocta/internal/model"
	"halocta/internal/portalpage"
	"halocta/internal/snapshot"
)

// Browser origins omit the default port. Keep non-standard ports distinct.
func canonicalPortalOrigin(origin string) string {
	origin = strings.ToLower(origin)
	if strings.HasSuffix(origin, ":443") {
		if _, _, err := net.SplitHostPort(strings.TrimPrefix(origin, "https://")); err == nil {
			origin = strings.TrimSuffix(origin, ":443")
		}
	}
	return origin
}

// Every redirect is built from configuration. Only the actual Host selects
// the matching configured origin, never a forwarded header or a query value.
func (p *Portal) originForHost(host string) string {
	expected := canonicalPortalOrigin("https://" + host)
	if expected == canonicalPortalOrigin(p.cfg.Origin) {
		return p.cfg.Origin
	}
	root := p.deps.Snap.Get().Portal
	var origin string
	hasCustom := false
	if root != nil {
		root.AnyPortal(func(profile model.PortalSettings) bool {
			if profile.PortalOrigin == "" {
				return false
			}
			hasCustom = true
			if !profile.Disabled && expected == canonicalPortalOrigin(profile.PortalOrigin) {
				origin = profile.PortalOrigin
				return true
			}
			return false
		})
	}
	if !hasCustom && (p.cfg.IngressSite == "" || legacyPortalBackend(host, p.cfg.Listen)) {
		// An older proxy may send the backend address. A shared ingress can
		// also route another site's domain here, so never accept arbitrary
		// DNS names as the shared origin. POST still checks the public Origin.
		return p.cfg.Origin
	}
	return origin
}

func legacyPortalBackend(host, listen string) bool {
	if strings.EqualFold(host, listen) {
		return true
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	ip := net.ParseIP(host)
	return ip.IsPrivate() || ip.IsLoopback()
}

type portalOriginKey struct{}

func requestPortalOrigin(r *http.Request) string {
	origin, _ := r.Context().Value(portalOriginKey{}).(string)
	return origin
}

func (p *Portal) webSession(r *http.Request, token string) (portalSession, bool) {
	s, ok := p.lookup(token)
	if !ok || canonicalPortalOrigin(s.origin) != canonicalPortalOrigin(requestPortalOrigin(r)) {
		return portalSession{}, false
	}
	return s, true
}

func (s portalSession) settings(snap *snapshot.Snapshot) *model.PortalSettings {
	if snap.PortalVersion != s.version || snap.PortalDeadlineRevision(s.portalPath) != s.deadlineRevision {
		return nil
	}
	return snap.Portal.ForNetwork(s.device, s.ssid, s.clientIP)
}

func (s portalSession) loginPath() string {
	if s.portalPath == "" {
		return "/portal/" + s.token
	}
	return "/portal/" + s.portalPath + "?ticket=" + url.QueryEscape(s.token)
}

func (s portalSession) page(snap *snapshot.Snapshot) model.PortalPage {
	return profilePage(snap.PortalPage, s.settings(snap))
}

func profilePage(page model.PortalPage, profile *model.PortalSettings) model.PortalPage {
	if profile == nil || profile.Appearance == nil {
		return page
	}
	v := profile.Appearance
	if v.Primary != "" {
		page.Primary = v.Primary
	}
	if v.Background != "" {
		page.Background = v.Background
	}
	if v.Success != "" {
		page.Success = v.Success
	}
	if v.Brand != "" {
		page.Brand = v.Brand
	}
	if v.Title != "" {
		page.Title = v.Title
	}
	if v.Welcome != "" {
		page.Welcome = v.Welcome
	}
	if v.Theme != "" {
		page.Theme = v.Theme
	}
	if v.Footer != "" {
		page.Footer = v.Footer
	}
	if v.Logo != "" {
		page.Logo = v.Logo
	}
	if v.Layout != "" {
		page.Layout = v.Layout
	}
	return page
}

func (p *Portal) externalFor(s portalSession) bool {
	v := s.settings(p.deps.Snap.Get())
	return v != nil && v.GatewayEnabled && v.ExternalApproval && p.cfg.ApprovalKey != ""
}

// A public address is only a landing page. The NAS or gateway issues the
// session. Never allow choosing an authorization policy from a query string.
func (p *Portal) namedLogin(w http.ResponseWriter, r *http.Request) {
	snap := p.deps.Snap.Get()
	profile := snap.Portal.ByPath(r.PathValue("ticket"))
	if profile == nil || !profile.OpenAt(time.Now()) || canonicalPortalOrigin(profile.OriginOr(p.cfg.Origin)) != canonicalPortalOrigin(requestPortalOrigin(r)) {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	if !q.Has("ticket") {
		page := profilePage(snap.PortalPage, profile)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = portalpage.Render(w, page, portalpage.View{State: "entry"})
		return
	}
	ticket := q.Get("ticket")
	s, ok := p.webSession(r, ticket)
	if !ok || len(q["ticket"]) != 1 || ticket != s.token || s.settings(snap) != profile {
		p.portalError(w, http.StatusGone, "门户与当前网络不匹配或申请已过期，请重新连接。")
		return
	}
	p.render(w, ticket, s, portalpage.View{})
}
