// Package portalingress serves approved guest origins for independently
// authenticated site Portal services.
package portalingress

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"halocta/internal/model"
	"halocta/internal/portalpage"
)

type Config struct {
	Origin                 string            `json:"origin"`
	LegacyControllerOrigin string            `json:"legacy_controller_origin,omitempty"`
	PortalOrigins          []string          `json:"portal_origins,omitempty"`
	Sites                  []Site            `json:"sites"`
	Controllers            []Controller      `json:"controllers,omitempty"`
	Page                   *model.PortalPage `json:"page,omitempty"`
}

type Site struct {
	ID       string   `json:"id"`
	Upstream string   `json:"upstream"`
	Gateways []string `json:"gateways"`
}

type ingress struct {
	sites    map[string]*httputil.ReverseProxy
	gateways map[string]string
}

// New builds a routing table from registered sites and gateways. Tokens
// select the site, which still verifies all credentials and session state.
func New(cfg Config, roots *x509.CertPool) (http.Handler, error) {
	origin, ok := model.NormalizeSystemOrigin(cfg.Origin)
	if !ok || !model.ValidPortalOrigin(cfg.Origin) || (len(cfg.Sites) == 0 && len(cfg.Controllers) == 0) {
		return nil, errors.New("an HTTPS portal origin and at least one site or controller are required")
	}
	shared := strings.TrimPrefix(origin, "https://")
	h := ingress{sites: make(map[string]*httputil.ReverseProxy, len(cfg.Sites)), gateways: map[string]string{}}
	// Register routes by exact public authority. Only the shared origin
	// exposes machine APIs. A controller domain opts into native browser
	// flows separately, by also appearing in PortalOrigins.
	mux := http.NewServeMux()
	h.mountBrowser(mux)
	routes := map[string]*http.ServeMux{shared: mux}
	for _, raw := range cfg.PortalOrigins {
		canonical, ok := model.NormalizePortalOrigin(raw)
		if !ok || raw != canonical || len(cfg.Sites) == 0 {
			return nil, errors.New("dedicated portal origins require a canonical HTTPS domain and a site")
		}
		host := strings.TrimPrefix(canonical, "https://")
		if routes[host] != nil {
			return nil, errors.New("dedicated portal origins must be unique and separate from the shared origin")
		}
		routes[host] = http.NewServeMux()
		h.mountBrowser(routes[host])
	}
	if err := mountControllers(routes, cfg, shared); err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	transport.ResponseHeaderTimeout = 25 * time.Second
	transport.MaxIdleConnsPerHost = 16
	for _, site := range cfg.Sites {
		if !model.ValidPortalGatewayID(site.ID) || h.sites[site.ID] != nil {
			return nil, errors.New("invalid or duplicate Portal site ID")
		}
		upstream, err := siteUpstream(site.Upstream)
		if err != nil {
			return nil, fmt.Errorf("portal site %s: %w", site.ID, err)
		}
		if routes[hostKey(upstream.Host)] != nil {
			return nil, fmt.Errorf("portal site %s must use a dedicated upstream address", site.ID)
		}
		h.sites[site.ID] = siteProxy(site.ID, upstream, transport)
		for _, gateway := range site.Gateways {
			if !model.ValidPortalGatewayID(gateway) || h.gateways[gateway] != "" {
				return nil, errors.New("invalid or duplicate Portal gateway ID")
			}
			h.gateways[gateway] = site.ID
		}
	}

	for _, path := range []string{"POST /portal/api/gateways/{gateway}/sessions", "GET /portal/api/gateways/{gateway}/grants", "PUT /portal/api/gateways/{gateway}/grants/{grant}"} {
		mux.HandleFunc(path, h.gateway)
	}
	mux.HandleFunc("GET /portal/api/approvals", h.sitePage)
	mux.HandleFunc("PUT /portal/api/approvals/{approval}", func(w http.ResponseWriter, r *http.Request) {
		h.ticket(w, r, r.PathValue("approval"))
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if handler := routes[hostKey(r.Host)]; handler != nil {
			handler.ServeHTTP(w, r)
		} else if r.URL.Path == "/healthz" && loopbackAddress(r.RemoteAddr) && loopbackAddress(r.Host) {
			mux.ServeHTTP(w, r)
		} else {
			http.Error(w, "unexpected Portal host", http.StatusMisdirectedRequest)
		}
	}), nil
}

func loopbackAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && net.ParseIP(host).IsLoopback()
}

func (h ingress) mountBrowser(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /{$}", landing)
	mux.HandleFunc("GET /portal/{$}", landing)
	mux.HandleFunc("GET /portal/teams", portalpage.TeamsScanner)
	mux.HandleFunc("GET /portal/teams-scan.js", portalpage.TeamsScannerScript)
	mux.HandleFunc("GET /portal/callback", func(w http.ResponseWriter, r *http.Request) {
		h.ticket(w, r, r.URL.Query().Get("state"))
	})
	for _, path := range []string{"POST /portal/{ticket}", "GET /portal/{ticket}/qr", "GET /portal/{ticket}/approval"} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) { h.ticket(w, r, r.PathValue("ticket")) })
	}
	mux.HandleFunc("GET /portal/{ticket}", func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("ticket")
		if !model.ValidPortalSlug(key) {
			h.ticket(w, r, key)
		} else if r.URL.Query().Has("ticket") {
			h.ticket(w, r, r.URL.Query().Get("ticket"))
		} else if len(h.sites) > 1 && r.URL.Query().Get("site") == "" {
			landing(w, r)
		} else {
			h.sitePage(w, r)
		}
	})
	mux.HandleFunc("GET /portal/sponsors", h.sitePage)
	mux.HandleFunc("POST /portal/sponsors", h.sitePage)
}

func landing(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
	_ = portalpage.Render(w, model.PortalPage{}, portalpage.View{State: "entry"})
}

func sameHost(a, b string) bool {
	return hostKey(a) == hostKey(b)
}

func hostKey(host string) string {
	if _, port, err := net.SplitHostPort(host); err == nil && port == "443" {
		host = strings.TrimSuffix(host, ":443")
	}
	return strings.ToLower(host)
}

func siteUpstream(raw string) (*url.URL, error) {
	if canonical, ok := model.NormalizeSystemOrigin(raw); ok && model.ValidPortalOrigin(raw) {
		return url.Parse(canonical)
	}
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "http" && u.User == nil && u.Path == "" && !strings.ContainsAny(raw, "\\?#") {
		if address, err := netip.ParseAddr(u.Hostname()); err == nil && address.IsLoopback() {
			return u, nil
		}
	}
	return nil, errors.New("upstream must be an HTTPS origin or a loopback HTTP origin")
}

func siteProxy(site string, upstream *url.URL, transport *http.Transport) *httputil.ReverseProxy {
	cookieFor := func(path string) string {
		if path == "/portal/sponsors" {
			return model.PortalReviewerCookieName(site)
		}
		return model.PortalCookieName(site)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(req *httputil.ProxyRequest) {
			req.SetURL(upstream)
			// The upstream URL still controls dialing and TLS verification.
			// Pass only the validated public Host to the site.
			req.Out.Host = req.In.Host
			req.Out.Header.Set(model.PortalIngressSiteHeader, site)
			req.Out.Header.Del("Cookie")
			if cookie, err := req.In.Cookie(cookieFor(req.In.URL.Path)); err == nil {
				req.Out.AddCookie(cookie)
			}
			if !strings.HasPrefix(req.In.URL.Path, "/portal/api/") {
				req.Out.Header.Del("Authorization")
			}
		},
		Transport: transport,
		ModifyResponse: func(res *http.Response) error {
			cookies := res.Header.Values("Set-Cookie")
			res.Header.Del("Set-Cookie")
			for _, value := range cookies {
				if cookie, err := http.ParseSetCookie(value); err == nil && cookie.Name == cookieFor(res.Request.URL.Path) {
					res.Header.Add("Set-Cookie", value)
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "访客站点暂时不可用，请稍后重试。", http.StatusBadGateway)
		},
	}
}

func (h ingress) ticket(w http.ResponseWriter, r *http.Request, ticket string) {
	site, ok := model.PortalTicketSite(ticket)
	if !ok || h.sites[site] == nil {
		http.Error(w, "接入申请无效或已过期。请重新打开访客网络登录页。", http.StatusGone)
		return
	}
	h.sites[site].ServeHTTP(w, r)
}

func (h ingress) gateway(w http.ResponseWriter, r *http.Request) {
	site, ok := h.gateways[r.PathValue("gateway")]
	if !ok {
		http.Error(w, "gateway access is disabled", http.StatusForbidden)
		return
	}
	if grant := r.PathValue("grant"); grant != "" {
		if owner, valid := model.PortalTicketSite(grant); !valid || owner != site {
			http.Error(w, "grant unavailable", http.StatusConflict)
			return
		}
	}
	h.sites[site].ServeHTTP(w, r)
}

func (h ingress) sitePage(w http.ResponseWriter, r *http.Request) {
	site := r.URL.Query().Get("site")
	if site == "" && len(h.sites) == 1 {
		for id := range h.sites {
			site = id
		}
	}
	if site == "" {
		http.Error(w, "approval site is required", http.StatusBadRequest)
		return
	}
	if proxy := h.sites[site]; proxy != nil {
		proxy.ServeHTTP(w, r)
		return
	}
	http.NotFound(w, r)
}
