package portalingress

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
	"halocta/internal/portalpage"
)

// The controller's public login origin comes only from the installed config.
// A redirect parameter may confirm this destination, never override it.
type Controller struct {
	ID           string                      `json:"id"`
	LoginSlug    string                      `json:"login_slug,omitempty"`
	LoginOrigin  string                      `json:"login_origin,omitempty"`
	Vendor       string                      `json:"vendor"`
	Origin       string                      `json:"origin"`
	Bridge       *portaldevice.FortiAPBridge `json:"bridge,omitempty"`
	ResultSocket string                      `json:"result_socket,omitempty"`
}

func ControllerPath(id string) string { return "/portal/device/" + id + "/login" }

// Keep the public name independent of the inventory key. The final /login
// distinguishes controller sign-in from a native portal at /portal/{slug}.
func ControllerLoginPath(slug string) string { return "/portal/" + slug + "/login" }

// Device IDs and result feeds are global. Public paths and return cookies
// belong to a single origin, even when two sites use the same path.
func mountControllers(routes map[string]*http.ServeMux, cfg Config, shared string) error {
	byHost := make(map[string][]Controller)
	ids, sockets := map[string]bool{}, map[string]bool{}
	for _, c := range cfg.Controllers {
		if !model.ValidPortalGatewayID(c.ID) || ids[c.ID] {
			return errors.New("invalid or duplicate controller ID")
		}
		ids[c.ID] = true
		if c.ResultSocket != "" {
			if sockets[c.ResultSocket] {
				return errors.New("result_socket must be distinct for each FortiGate gateway")
			}
			sockets[c.ResultSocket] = true
		}
		host := shared
		if c.LoginOrigin != "" {
			origin, ok := model.NormalizePortalOrigin(c.LoginOrigin)
			host = strings.TrimPrefix(origin, "https://")
			if !ok || origin != c.LoginOrigin || host == shared || c.LoginSlug == "" {
				return errors.New("a dedicated controller login requires a separate canonical HTTPS domain and a public login path")
			}
			if routes[host] == nil {
				routes[host] = http.NewServeMux()
			}
		}
		byHost[host] = append(byHost[host], c)
	}
	// The previous IP serves only controllers that still use the shared
	// origin. Never publish a dedicated controller under the fallback IP.
	if raw := cfg.LegacyControllerOrigin; raw != "" {
		old, ok := model.NormalizeSystemOrigin(raw)
		u, err := url.Parse(raw)
		if !ok || old != raw || err != nil || !model.ValidPortalOrigin(raw) ||
			net.ParseIP(u.Hostname()) == nil || len(byHost[shared]) == 0 || routes[hostKey(u.Host)] != nil {
			return errors.New("legacy controller origin must be a separate HTTPS IP address with shared controllers")
		}
		host := hostKey(u.Host)
		routes[host] = http.NewServeMux()
		byHost[host] = byHost[shared]
	}
	if len(byHost) == 0 {
		return nil
	}
	var page model.PortalPage
	if cfg.Page != nil {
		page = *cfg.Page
		if err := page.Validate(); err != nil {
			return err
		}
	}
	// Build the complete set of public hosts before checking destinations.
	// A controller must never receive credentials at another public portal.
	for host, rows := range byHost {
		origin := "https://" + host
		if host == shared {
			origin = cfg.Origin
		}
		if _, err := portaldevice.HTTPSOrigin(origin); err != nil {
			return err
		}
		if err := mountControllerOrigin(routes, host, origin, page, rows); err != nil {
			return err
		}
	}
	return nil
}

func mountControllerOrigin(routes map[string]*http.ServeMux, host, origin string, page model.PortalPage, rows []Controller) error {
	mux := routes[host]
	controllers := map[string]Controller{}
	bySlug := map[string]string{}
	for _, c := range rows {
		profile, ok := portaldevice.Lookup(c.Vendor)
		if !ok || profile.Path == "" {
			return errors.New("invalid controller vendor")
		}
		if c.LoginSlug != "" {
			if !model.ValidPortalSlug(c.LoginSlug) || bySlug[c.LoginSlug] != "" {
				return errors.New("invalid or duplicate public login path")
			}
			bySlug[c.LoginSlug] = c.ID
		}
		if c.Bridge != nil {
			if c.Vendor != "fortinet" {
				return errors.New("bridge mode requires a FortiAP")
			}
			if err := c.Bridge.Validate(); err != nil {
				return err
			}
			for _, addr := range c.Bridge.AccessPoints {
				if routes[hostKey(addr)] != nil {
					return errors.New("FortiAP login and guest portal must be separate")
				}
			}
		}
		if c.Bridge == nil || !c.Bridge.CheckOnly || c.Origin != "" {
			u, err := portaldevice.HTTPSOrigin(c.Origin)
			if err != nil || routes[hostKey(u.Host)] != nil {
				return errors.New("invalid controller HTTPS login origin")
			}
		}
		controllers[c.ID] = c
	}
	results, err := newControllerResults(rows)
	if err != nil {
		return err
	}
	returnPage := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
		_ = portalpage.Render(w, page, portalpage.View{State: "controller-return", Gateway: true, NetworkResult: results.lookup(r)})
	}
	mux.HandleFunc("GET /portal/network/return", returnPage)
	mux.HandleFunc("GET /portal/network/return/{$}", returnPage)
	login := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Frame-Options", "DENY")
		c, ok := controllers[r.PathValue("id")]
		session := r.PathValue("session")
		if !ok || (session != "" && c.Bridge == nil) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
			w.WriteHeader(http.StatusNotFound)
			_ = portalpage.Render(w, page, portalpage.View{State: "error", Message: "此登录地址已失效。请重新连接访客网络，使用网络提供的新登录页面。"})
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		params, err := url.ParseQuery(r.URL.RawQuery)
		var view portalpage.View
		var valid bool
		if c.Bridge != nil {
			if r.URL.RawPath == "" {
				view, valid = c.bridgeLogin(session, params, origin)
			}
		} else {
			view, valid = c.login(params, origin)
		}
		action := "'none'"
		if err == nil && valid && view.Controller != nil {
			action = "https://" + view.Controller.Host
			// Chromium checks form-action again on a gateway's 302/303.
			// Allow only the configured result page in addition to the
			// appliance. The form itself still posts directly to the gateway.
			if c.ResultSocket != "" {
				action += " " + origin + "/portal/network/return"
			}
			results.begin(w, r, c.ID, params)
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action "+action)
		if err != nil || !valid {
			w.WriteHeader(http.StatusBadRequest)
			view = portalpage.View{State: "error", Message: "网络设备的登录参数不完整或与配置不符。请重新连接访客网络，仍有问题时请联系管理员。"}
			// A bridge SSID may still point at the gateway's external URL.
			// Explain the mismatch without ever trusting the reported host.
			if err == nil && c.ResultSocket != "" && params.Has("ssid") && params.Has("apmac") {
				v, ok := inspectFortiReturn(params)
				host, _, _ := net.SplitHostPort(v.ReportedHost)
				if ok && net.ParseIP(host) != nil && v.ReportedHost != strings.TrimPrefix(c.Origin, "https://") {
					if v.State == "fortiap-check-http" {
						view = v
					} else {
						view = portalpage.View{State: "controller-mismatch", Gateway: true, ReportedHost: v.ReportedHost}
					}
				}
			}
		}
		if c.ResultSocket != "" || (c.Bridge != nil && c.Bridge.CheckOnly) {
			// Never log the URL. Both the path and the query can carry credentials
			// or session identifiers.
			peer, _, _ := net.SplitHostPort(r.RemoteAddr)
			result := c.checkRedirect(params, session, peer, err == nil && valid)
			if c.ResultSocket != "" {
				log.Printf("FortiGate redirect id=%s %s", c.ID, result)
			} else {
				log.Printf("FortiAP check id=%s %s", c.ID, result)
			}
		}
		_ = portalpage.Render(w, page, view)
	}
	// Only the shared origin and its compatibility IP have old inventory
	// paths to preserve. A new public domain exposes only named paths.
	if rows[0].LoginOrigin == "" {
		mux.HandleFunc("GET "+ControllerPath("{id}"), login)
		mux.HandleFunc("GET "+ControllerPath("{id}")+"/{session}", login)
	}
	for slug, id := range bySlug {
		// Serve the form in place. Redirecting to the legacy path would
		// expose the inventory ID and replay the appliance's query string.
		serve := func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("id", id)
			login(w, r)
		}
		path := ControllerLoginPath(slug)
		mux.HandleFunc("GET "+path, serve)
		if controllers[id].Bridge != nil {
			mux.HandleFunc("GET "+path+"/{session}", serve)
		}
	}
	return nil
}

var sessionID = regexp.MustCompile(`^[a-zA-Z0-9._~-]{1,256}$`)

// All output labels are constants, including those derived from query keys.
func (c Controller) checkRedirect(q url.Values, session, peer string, matched bool) string {
	flags := []string{"result=mismatch"}
	if matched {
		flags[0] = "result=match"
	}
	if session != "" {
		flags = append(flags, "path_session")
	}
	known := 0
	for _, key := range []string{"ap_ip", "ap_port", "url", "post", "magic", "ssid", "usermac", "userip", "apmac", "token", "redirect_url", "login", "auth", "session", "action", "gateway"} {
		if q.Has(key) {
			known++
			flags = append(flags, key)
			if len(q[key]) > 1 {
				flags = append(flags, "duplicate")
			}
		}
	}
	if known < len(q) {
		flags = append(flags, "other_fields")
	}
	if peer != "" && q.Get("ap_ip") == peer {
		flags = append(flags, "ap_ip_equals_peer")
	}
	var registeredAPs []string
	if c.Bridge != nil {
		registeredAPs = c.Bridge.AccessPoints
	}
	for _, registered := range registeredAPs {
		ip, port, _ := strings.Cut(registered, ":")
		if ip == q.Get("ap_ip") && port == q.Get("ap_port") {
			flags = append(flags, "registered_pair")
			break
		}
	}
	if u, err := url.Parse(q.Get("post")); err == nil && u.Host != "" && u.User == nil {
		if u.Scheme == "https" {
			flags = append(flags, "post_https")
		} else if u.Scheme == "http" {
			flags = append(flags, "post_http")
		}
		if u.EscapedPath() == "/fgtauth" {
			flags = append(flags, "post_fgtauth")
		}
		// In bridge mode the caller and AP can share a subnet. Compare only
		// literal IPs for diagnostics. Never trust userip or resolve a POST host.
		if matched && len(q["userip"]) == 1 {
			host, client := net.ParseIP(u.Hostname()), net.ParseIP(q.Get("userip"))
			if host != nil && client != nil {
				if host.Equal(client) {
					flags = append(flags, "post_ip_equals_userip")
				} else {
					flags = append(flags, "post_ip_differs_from_userip")
				}
				if client.Equal(net.ParseIP(peer)) {
					flags = append(flags, "userip_equals_peer")
				}
			}
		}
		for _, registered := range registeredAPs {
			ip, port, _ := strings.Cut(registered, ":")
			if ip == u.Hostname() {
				flags = append(flags, "post_matches_registered_ip")
				if port == u.Port() {
					flags = append(flags, "post_matches_registered_port")
				}
				break
			}
		}
	}
	return strings.Join(flags, " ")
}

func inspectFortiReturn(q url.Values) (portalpage.View, bool) {
	var empty portalpage.View
	if len(q["post"]) == 1 && len(q["magic"]) == 1 &&
		sessionID.MatchString(q.Get("magic")) && !q.Has("ap_ip") && !q.Has("ap_port") && !q.Has("switch_url") {
		raw := q.Get("post")
		u, err := url.Parse(raw)
		if err != nil || u.User != nil || u.EscapedPath() != "/fgtauth" || strings.ContainsAny(raw, "?#%\\") ||
			(u.Scheme != "https" && u.Scheme != "http") {
			return empty, false
		}
		if _, err := portaldevice.HTTPSOrigin("https://" + u.Host); err != nil {
			return empty, false
		}
		state := "fortiap-check-https"
		if u.Scheme == "http" {
			state = "fortiap-check-http"
		}
		return portalpage.View{State: state, Gateway: true, ReportedHost: u.Host}, true
	}
	return empty, false
}

func (c Controller) bridgeLogin(session string, q url.Values, guest string) (portalpage.View, bool) {
	var empty portalpage.View
	if c.Bridge.FGTAuth && !c.Bridge.CheckOnly {
		// An external-auth SSID sends its own POST destination. Require the
		// exact provisioned HTTPS endpoint, even when a valid magic is present.
		if session != "" || !q.Has("post") || q.Has("ap_ip") || q.Has("ap_port") || q.Has("switch_url") {
			return empty, false
		}
		return c.login(q, guest)
	}
	if session == "" && c.Bridge.CheckOnly {
		return inspectFortiReturn(q)
	}
	if !sessionID.MatchString(session) || session == "." || session == ".." ||
		len(q["ap_ip"]) != 1 || len(q["ap_port"]) != 1 || len(q["url"]) > 1 ||
		q.Has("post") || q.Has("magic") || q.Has("switch_url") {
		return empty, false
	}
	b := c.Bridge
	for _, registered := range b.AccessPoints {
		ip, port, _ := strings.Cut(registered, ":")
		if ip != q.Get("ap_ip") || port != q.Get("ap_port") {
			continue
		}
		if b.CheckOnly {
			return portalpage.View{State: "bridge-check", Gateway: true}, true
		}
		target := c.Origin
		form := &portalpage.ControllerForm{
			Action: target + strings.Replace(b.PostPath, "{session}", session, 1),
			Host:   strings.TrimPrefix(target, "https://"), UserField: b.UserField(),
			PasswordField: b.PassField(), Hidden: make(map[string]string),
		}
		if b.SessionField != "" {
			form.Hidden[b.SessionField] = session
		}
		if b.ReturnField != "" {
			// The original navigation can be any third-party URL.
			form.Hidden[b.ReturnField] = guest + "/portal/network/return"
		}
		return portalpage.View{Controller: form}, true
	}
	return empty, false
}

func (c Controller) login(q url.Values, origin string) (portalpage.View, bool) {
	profile, _ := portaldevice.Lookup(c.Vendor)
	form := &portalpage.ControllerForm{Action: c.Origin + profile.Path, Host: strings.TrimPrefix(c.Origin, "https://"), UserField: "username", Hidden: map[string]string{}}
	view := portalpage.View{Controller: form}
	for _, k := range []string{"post", "switch_url", "magic", "err_flag"} {
		if len(q[k]) > 1 {
			return view, false
		}
	}
	matches := func(key string) bool {
		raw := q.Get(key)
		target, err := url.Parse(raw)
		return err == nil && target.Scheme == "https" && target.User == nil && sameHost(target.Host, form.Host) &&
			target.EscapedPath() == profile.Path && !strings.ContainsAny(raw, "?#%\\")
	}
	switch c.Vendor {
	case "fortinet":
		if !sessionID.MatchString(q.Get("magic")) || (q.Has("post") && !matches("post")) {
			return view, false
		}
		form.Hidden["magic"] = q.Get("magic")
	case "cisco":
		if !matches("switch_url") {
			return view, false
		}
		form.Hidden["buttonClicked"] = "4"
		form.Hidden["err_flag"] = "0"
		form.Hidden["redirect_url"] = origin + "/portal/network/return"
		if flag := q.Get("err_flag"); flag != "" && flag != "0" {
			view.Message = "控制器未完成认证，请核对账号后重试。"
		}
	case "aruba":
		form.UserField = "user"
		form.Hidden["cmd"] = "authenticate"
		form.Hidden["url"] = origin + "/portal/network/return"
	default:
		return view, false
	}
	return view, true
}
