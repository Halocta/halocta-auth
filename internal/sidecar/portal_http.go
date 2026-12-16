package sidecar

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/skip2/go-qrcode"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/portalpage"
	"halocta/internal/snapshot"
)

func (p *Portal) render(w http.ResponseWriter, token string, s portalSession, view portalpage.View) {
	scan := token == s.scan
	view.Token, view.State, view.Device, view.MAC = token, s.state, s.device, s.key.mac
	view.Scan = scan
	if !scan && (s.pass.username != "" || !s.signupExpiry.IsZero() || s.method == "byod" || s.method == "self-register") && s.state == "granted" {
		view.RemainingMinutes = max(0, int((time.Until(s.expires)+time.Minute-1)/time.Minute))
	}
	view.Gateway = s.key.gateway != ""
	view.QR = !scan && p.employeeApprovalAvailable(s)
	view.External = view.Gateway && !scan && s.pass.username == "" && p.externalFor(s)
	view.Requested = s.approvalID != ""
	view.Password = p.methodAllowed(s, token, "password")
	view.GuestPass = p.methodAllowed(s, token, "guest-pass")
	view.SelfRegister = p.methodAllowed(s, token, "self-register")
	view.SelfRegistered = s.method == "self-register"
	view.BYOD = p.methodAllowed(s, token, "byod")
	if settings := s.settings(p.deps.Snap.Get()); settings != nil {
		view.RegistrationFields, view.SignupFields = settings.RegistrationFields, settings.SignupFields
		view.RegistrationCodeMinutes, view.SignupCodeMinutes = settings.RegistrationCodeMinutes, settings.SignupCodeMinutes
		view.Terms, view.Honeypot = settings.Terms, settings.Honeypot
		view.FlowLabels, view.FlowOrder, view.DefaultFlow = settings.FlowLabels, settings.FlowOrder, settings.DefaultFlow
		view.FlowIcons = settings.FlowIcons
		if !scan && s.state == "granted" {
			view.RedirectAfter = settings.RedirectAfter
		}
		view.SponsoredPass = view.GuestPass && settings.SponsoredPass
		view.BYODMinutes = settings.BYODMinutes
		if p.methodAllowed(s, token, "signup") {
			view.SignupMinutes = settings.SignupMinutes
		}
		view.Apply = !scan && (settings.AllowsGuestApplication() || !s.submitted.IsZero())
	}
	view.WeChat = p.methodAllowed(s, token, "wechat")
	view.WeComLogin = p.methodAllowed(s, token, "wecom-login")
	view.Sponsor = p.methodAllowed(s, token, "sponsor")
	view.Submitted = !s.submitted.IsZero()
	view.ApprovalMail = s.approvalMail
	if view.Submitted && s.state == "pending" {
		view.ApprovalMinutes = s.approvalMinutes(time.Now())
		view.Applicant, view.Purpose = s.applicant, s.purpose
		view.VerifiedPass = s.pass.username != ""
	}
	if view.Submitted && view.Gateway && !scan && s.state == "granted" {
		view.GrantedUntil = s.expires.Local().Format("2006-01-02 15:04:05 UTC-07:00")
	}
	view.Email = p.methodAllowed(s, token, "email")
	view.Teams, view.WeCom = p.methodAllowed(s, token, "teams"), p.methodAllowed(s, token, "wecom")
	view.CodeSent = view.CodeSent || (s.mailCode != "" && s.mailPurpose == "email")
	if view.Apply && view.Confirm == "" && (view.Submitted || !view.HasDirectLogin()) {
		view.Approval = true
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = portalpage.Render(w, s.page(p.deps.Snap.Get()), view)
}

func (p *Portal) methodAllowed(s portalSession, token, method string) bool {
	if !p.availableFor(s.settings(p.deps.Snap.Get()), method) {
		return false
	}
	scan := token == s.scan
	if s.pass.username != "" && s.state == "pending" {
		return scan && method == "sponsor" && !s.submitted.IsZero()
	}
	if s.key.gateway != "" && (method == "teams" || method == "wecom") {
		return scan && p.gatewayApprovers(s, method)
	}
	if method == "sponsor" {
		settings := s.settings(p.deps.Snap.Get())
		return scan && settings != nil && settings.AllowsGuestApplication()
	}
	return !scan || method == "teams"
}

func (p *Portal) employeeApprovalAvailable(s portalSession) bool {
	return p.methodAllowed(s, s.scan, "sponsor") || p.methodAllowed(s, s.scan, "teams") || p.methodAllowed(s, s.scan, "wecom")
}

func (p *Portal) portalError(w http.ResponseWriter, status int, message string) {
	state := "error"
	if status == http.StatusGone {
		state = "expired"
		message += " 请回到需要联网的终端，重新连接访客网络。"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = portalpage.Render(w, p.deps.Snap.Get().PortalPage, portalpage.View{State: state, Message: message})
}

func (p *Portal) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /portal/callback", p.callback)
	p.teamsRoutes(mux)
	p.gatewayRoutes(mux)
	mux.HandleFunc("GET /portal/sponsors", p.sponsorInbox)
	mux.HandleFunc("POST /portal/sponsors", p.sponsorInbox)
	mux.HandleFunc("GET /portal/{ticket}/qr", func(w http.ResponseWriter, r *http.Request) {
		token := r.PathValue("ticket")
		s, ok := p.webSession(r, token)
		if !ok || token != s.token || s.state != "pending" || !p.employeeApprovalAvailable(s) ||
			(s.submitted.IsZero() && p.availableFor(s.settings(p.deps.Snap.Get()), "sponsor") && !p.methodAllowed(s, s.scan, "teams") && !p.methodAllowed(s, s.scan, "wecom")) {
			http.NotFound(w, r)
			return
		}
		png, err := qrcode.Encode(s.origin+"/portal/"+s.scan, qrcode.Medium, 224)
		if err != nil {
			http.Error(w, "二维码不可用", 500)
			return
		}
		w.Header().Set("Content-Type", "image/png")
		w.Write(png)
	})
	mux.HandleFunc("GET /portal/{ticket}", func(w http.ResponseWriter, r *http.Request) {
		token := r.PathValue("ticket")
		if model.ValidPortalSlug(token) && p.deps.Snap.Get().Portal.ByPath(token) != nil {
			p.namedLogin(w, r)
			return
		}
		s, ok := p.webSession(r, token)
		if !ok {
			p.portalError(w, http.StatusGone, "接入申请已过期。")
			return
		}
		if token == s.token && s.portalPath != "" {
			http.Redirect(w, r, s.loginPath(), http.StatusFound)
			return
		}
		p.render(w, token, s, portalpage.View{})
	})
	mux.HandleFunc("GET /portal/{ticket}/approval", func(w http.ResponseWriter, r *http.Request) {
		token := r.PathValue("ticket")
		s, ok := p.webSession(r, token)
		if !ok || token != s.token {
			p.portalError(w, http.StatusGone, "接入申请已过期。")
			return
		}
		if s.state == "pending" && !p.employeeApprovalAvailable(s) && !(s.key.gateway != "" && p.externalFor(s)) {
			p.portalError(w, http.StatusForbidden, "此站点尚未启用访客审批。")
			return
		}
		p.render(w, token, s, portalpage.View{Approval: true})
	})
	mux.HandleFunc("POST /portal/{ticket}", p.authenticateWeb)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://login.microsoftonline.com https://login.work.weixin.qq.com https://open.weixin.qq.com")
		if r.Header.Get(model.PortalIngressSiteHeader) != p.cfg.IngressSite {
			p.portalError(w, http.StatusServiceUnavailable, "访客入口暂时无法连接本站点。请稍后重试。")
			return
		}
		origin := p.originForHost(r.Host)
		service := strings.HasPrefix(r.URL.Path, "/portal/api/")
		if origin == "" || (service && origin != p.cfg.Origin) {
			http.Error(w, "unexpected Portal host", http.StatusMisdirectedRequest)
			return
		}
		if r.Method == http.MethodPost && !service {
			values := r.Header.Values("Origin")
			if len(values) != 1 || (values[0] != origin && values[0] != canonicalPortalOrigin(origin)) {
				p.portalError(w, http.StatusForbidden, "来源无效，请重新打开终端的网络登录页。")
				return
			}
		}
		if r.Method == http.MethodPost || r.URL.Path == "/portal/callback" {
			select {
			case p.webSlots <- struct{}{}:
				defer func() { <-p.webSlots }()
			default:
				p.portalError(w, http.StatusTooManyRequests, "站点正在处理其他申请，请稍后返回登录页重试。")
				return
			}
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), portalOriginKey{}, origin)))
	})
}
func (p *Portal) authenticateWeb(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("ticket")
	s, ok := p.webSession(r, token)
	if !ok || s.state != "pending" {
		p.portalError(w, http.StatusGone, "接入申请已处理或过期。")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		p.portalError(w, http.StatusBadRequest, "表单无效，请返回登录页重试。")
		return
	}
	s.otpVerified = false
	s.source, s.sponsorSID = "", ""
	method := r.PostForm.Get("method")
	if method == "send-signup" || method == "send-self-register" || method == "send-request-sponsor" {
		method = strings.TrimPrefix(method, "send-")
	}
	switch method {
	case "request-sponsor", "self-register", "byod", "signup", "signup-login", "guest-pass":
		if !p.checkForm(w, r, s, s.settings(p.deps.Snap.Get())) {
			return
		}
	}
	if method == "request-sponsor" {
		p.requestSponsor(w, r, s, token)
		return
	}
	if method == "request-approval" {
		if token != s.token || s.key.gateway == "" || s.pass.username != "" || !p.externalFor(s) {
			p.portalError(w, http.StatusForbidden, "企业审批不可用。")
			return
		}
		p.mu.Lock()
		live := p.tokens[s.token]
		if live != nil && live.state == "pending" && live.validAt(p.deps.Snap.Get(), time.Now()) && live.approvalID == "" && live.pass.username == "" {
			live.approvalID = p.routedToken()
		}
		p.mu.Unlock()
		http.Redirect(w, r, "/portal/"+token+"/approval", http.StatusSeeOther)
		return
	}
	actor := ""
	view := portalpage.View{EmailAddress: strings.TrimSpace(r.PostForm.Get("email")), Username: strings.TrimSpace(r.PostForm.Get("username"))}
	fail := func(msg string) {
		view.Method, view.Message = method, msg
		p.render(w, token, s, view)
	}
	if method == "confirm" {
		id := r.PostForm.Get("confirmation")
		cookie, err := r.Cookie(model.PortalCookieName(p.cfg.IngressSite))
		p.mu.Lock()
		f, ok := p.flows[id]
		valid := err == nil && ok && f.token == token && f.origin == requestPortalOrigin(r) && cookie.Value == f.browser && f.actor != "" && time.Now().Before(f.expires)
		if valid {
			delete(p.flows, id)
		}
		p.mu.Unlock()
		if !valid || !p.methodAllowed(s, token, f.method) {
			fail("确认已过期，请重新登录")
			return
		}
		actor, method = f.actor, f.method
	} else {
		if method == "send-email" {
			method = "email"
		}
		if !p.methodAllowed(s, token, method) {
			p.portalError(w, http.StatusForbidden, "此认证方式不可用，请返回登录页选择其他方式。")
			return
		}
		switch method {
		case "teams", "wecom", "wecom-login", "wechat":
			p.beginOAuth(w, r, s, token, method)
			return
		case "email":
			send := r.PostForm.Get("method") == "send-email"
			subject, err := p.mailCode(s, strings.TrimSpace(r.PostForm.Get("email")), r.PostForm.Get("code"), send)
			if err != nil {
				fail(err.Error())
				return
			}
			if send {
				view.Method, view.Message = "email", "验证码已发送，请查看企业邮箱。"
				view.Notice, view.CodeSent = true, true
				p.render(w, token, s, view)
				return
			}
			actor = subject
			s.mailCode = "" // A verified code has already been consumed.
		case "signup", "signup-login":
			if method == "signup" {
				if !p.collectRegistration(w, r, &s, method) {
					return
				}
				view.Registration = s.registration
			}
			actor = view.Username
			expires, ok := p.signup(s, actor, r.PostForm.Get("password"), method == "signup")
			if !ok {
				fail("未能注册或登录。请检查访客账号、密码及有效期，或换用其他账号。")
				return
			}
			s.signupExpiry = expires
		case "self-register":
			if !p.collectRegistration(w, r, &s, method) {
				return
			}
			view.Registration = s.registration
			actor = "guest:" + s.key.mac
		case "guest-pass":
			actor = view.Username
			pass, ok := p.verifyGuestPass(actor, r.PostForm.Get("password"))
			if !ok {
				d := p.deps
				d.requestEndpoint = &s.endpoint
				if !model.ValidLocalUsername(actor) {
					actor = ""
				}
				d.logAuthBy(method, s.key.nas, s.key.port, actor, "portal", "invalid", "guest credential check failed")
				fail("访客账号或密码不正确，或账号已失效。请向接待人核对。")
				return
			}
			s.pass = pass
			if settings := s.settings(p.deps.Snap.Get()); settings != nil && settings.SponsoredPass {
				p.submitApplication(w, r, s, actor, "")
				return
			}
		case "password", "sponsor", "byod":
			if method == "byod" && r.PostForm.Get("confirm_device") != "yes" {
				fail("请确认正在登记本人的设备。")
				return
			}
			actor = strings.TrimSpace(r.PostForm.Get("username"))
			if actor == "" || (method == "sponsor" && len(actor) > 256) || p.deps.locked(actor) {
				fail("账号、密码或动态码无效")
				return
			}
			snap := p.deps.Snap.Get()
			dir := snap.Directory
			if method == "password" {
				dir = dir.PortalLogin(s.settings(snap))
			}
			check := dir.Check
			if method == "sponsor" {
				check = dir.CheckSponsor
			}
			user, result := check(r.Context(), actor, r.PostForm.Get("password"))
			if method == "sponsor" {
				s.sponsorSID = user.SID
			}
			s.source = user.Source
			s.otpVerified = result == snapshot.VerdictGranted && user.MFASecret != "" && otp.Verify(user.MFASecret, r.PostForm.Get("otp"), time.Now())
			if result != snapshot.VerdictGranted {
				if result != snapshot.VerdictUnverifiable {
					p.deps.noteFailure(actor)
				}
				p.deps.logAuth(s.key.nas, s.key.port, actor, "portal-"+method, "invalid", "credential check failed")
				fail("账号、密码或动态码无效")
				return
			}
		}
	}
	if method == "sponsor" && r.PostForm.Get("decision") == "deny" {
		if err := p.denySponsor(r.Context(), s, actor); err != nil {
			fail(err.Error())
			return
		}
		http.Redirect(w, r, "/portal/"+token, http.StatusSeeOther)
		return
	}
	if method == "sponsor" && r.PostForm.Get("decision") != "" && r.PostForm.Get("decision") != "approve" {
		fail("请选择批准或拒绝。")
		return
	}
	if err := p.approve(r.Context(), s, actor, method); err != nil {
		message := "站点暂时无法完成授权，请稍后重试或联系网络管理员。"
		if denied, ok := err.(portalDenial); ok {
			message = denied.advice
		}
		fail(message)
		return
	}
	http.Redirect(w, r, "/portal/"+token, http.StatusSeeOther)
}
