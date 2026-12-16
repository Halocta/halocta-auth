package sidecar

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"halocta/internal/maildelivery"
	"halocta/internal/model"
	"halocta/internal/portalpage"
)

type portalFlow struct {
	token, method, browser, verifier, nonce, actor, origin string
	expires                                                time.Time
}

var tenantGUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (p *Portal) validateProviders() error {
	c := p.cfg
	if c.TeamsTenant != "" || c.TeamsSecret != "" || c.TeamsClient != "" {
		if !tenantGUID.MatchString(c.TeamsTenant) || c.TeamsSecret == "" || c.TeamsClient == "" {
			return errors.New("Teams requires an Entra tenant GUID, client ID and secret")
		}
	}
	if c.WeComCorp != "" || c.WeComAgent != "" || c.WeComSecret != "" {
		if c.WeComCorp == "" || c.WeComAgent == "" || c.WeComSecret == "" {
			return errors.New("WeCom requires corp, agent and secret")
		}
	}
	if c.SMTPHost != "" {
		addr, err := mail.ParseAddress(c.SMTPFrom)
		if err != nil || addr.Address != c.SMTPFrom || strings.ContainsAny(c.SMTPFrom, "\r\n") {
			return errors.New("invalid SMTP sender")
		}
	}
	return nil
}

type portalApplications struct {
	PortalConfig
	wechat model.PortalApp
}

// Only the default portal and legacy profiles can use local or site-wide
// credentials. Missing or incomplete scoped credentials disable that method.
func (p *Portal) providerConfig(site *model.SiteSettings, scope string) portalApplications {
	c := portalApplications{PortalConfig: p.cfg}
	if scope != "" {
		c.PortalConfig = PortalConfig{Origin: p.cfg.Origin}
	}
	if site != nil {
		app := func(provider string) (model.PortalApp, bool) {
			a, ok := site.PortalApps[model.PortalAppKey(scope, provider)]
			if !ok || (scope != "" && (!a.ValidIDs(provider) || a.Secret == "")) {
				return model.PortalApp{}, false
			}
			return a, true
		}
		if a, ok := app("wecom"); ok {
			c.WeComCorp, c.WeComAgent, c.WeComSecret = a.Organization, a.ClientID, a.Secret
		}
		if a, ok := app("teams"); ok {
			c.TeamsTenant, c.TeamsClient, c.TeamsSecret = a.Organization, a.ClientID, a.Secret
		}
		if a, ok := app("wechat"); ok && a.ValidIDs("wechat") && a.Secret != "" {
			c.wechat = a
		}
	}
	return c
}

// Resolve the profile and its secrets from one snapshot. The browser supplies
// neither an application identifier nor a profile selector during OAuth.
func (p *Portal) sessionApplications(s portalSession) (portalApplications, bool) {
	snap := p.deps.Snap.Get()
	settings := s.settings(snap)
	if settings == nil || !settings.OpenAt(time.Now()) {
		return portalApplications{}, false
	}
	return p.providerConfig(snap.Site, settings.AppScope), true
}

func (p *Portal) available(method string) bool {
	root := p.deps.Snap.Get().Portal
	return root != nil && root.AnyPortal(func(v model.PortalSettings) bool { return p.availableFor(&v, method) })
}

func (p *Portal) availableOnOrigin(origin, method string) bool {
	root := p.deps.Snap.Get().Portal
	return root != nil && root.AnyPortal(func(v model.PortalSettings) bool {
		return canonicalPortalOrigin(v.OriginOr(p.cfg.Origin)) == canonicalPortalOrigin(origin) && p.availableFor(&v, method)
	})
}

func (p *Portal) availableFor(settings *model.PortalSettings, method string) bool {
	if settings == nil || !settings.OpenAt(time.Now()) || (!settings.Enabled && !settings.GatewayEnabled) {
		return false
	}
	switch method {
	case "teams":
		return settings.Teams && p.providerConfig(p.deps.Snap.Get().Site, settings.AppScope).TeamsSecret != ""
	case "wecom", "wecom-login":
		c := p.providerConfig(p.deps.Snap.Get().Site, settings.AppScope)
		enabled := (method == "wecom" && settings.WeCom) || (method == "wecom-login" && settings.WeComLogin)
		return enabled && c.WeComCorp != "" && c.WeComAgent != "" && c.WeComSecret != ""
	case "wechat":
		return settings.WeChat && p.providerConfig(p.deps.Snap.Get().Site, settings.AppScope).wechat.Secret != ""
	case "guest-pass":
		return settings.GuestPass || (settings.SponsoredPass && settings.HasSponsors())
	case "signup", "signup-login":
		return settings.SignupMinutes > 0
	case "self-register":
		return settings.GuestRegistration == "self"
	case "byod":
		return settings.BYODGroup != ""
	case "email":
		return len(settings.EmailDomains) > 0 && p.cfg.SMTPHost != ""
	case "password":
		return settings.Password
	case "sponsor":
		return settings.HasSponsors()
	}
	return false
}
func (c PortalConfig) msOAuth() oauth2.Config {
	base := "https://login.microsoftonline.com/" + c.TeamsTenant + "/oauth2/v2.0/"
	return oauth2.Config{ClientID: c.TeamsClient, ClientSecret: c.TeamsSecret, RedirectURL: c.Origin + "/portal/callback", Scopes: []string{"openid", "profile"}, Endpoint: oauth2.Endpoint{AuthURL: base + "authorize", TokenURL: base + "token", AuthStyle: oauth2.AuthStyleInParams}}
}
func (p *Portal) beginOAuth(w http.ResponseWriter, r *http.Request, s portalSession, token, method string) {
	c, ok := p.sessionApplications(s)
	if !ok {
		p.portalError(w, http.StatusGone, "接入申请已失效。")
		return
	}
	c.Origin = requestPortalOrigin(r)
	f := portalFlow{token: token, origin: c.Origin, method: method, browser: portalToken(), nonce: portalToken(), verifier: oauth2.GenerateVerifier(), expires: time.Now().Add(5 * time.Minute)}
	state := p.routedToken()
	var dest string
	switch method {
	case "teams":
		cfg := c.msOAuth()
		dest = cfg.AuthCodeURL(state, oauth2.S256ChallengeOption(f.verifier), oidc.Nonce(f.nonce))
	case "wechat":
		q := url.Values{"appid": {c.wechat.ClientID}, "redirect_uri": {c.Origin + "/portal/callback"},
			"response_type": {"code"}, "scope": {"snsapi_login"}, "state": {state}}
		dest = "https://open.weixin.qq.com/connect/qrconnect?" + q.Encode() + "#wechat_redirect"
	case "wecom", "wecom-login":
		q := url.Values{"login_type": {"CorpApp"}, "appid": {c.WeComCorp}, "agentid": {c.WeComAgent}, "redirect_uri": {c.Origin + "/portal/callback"}, "state": {state}}
		dest = "https://login.work.weixin.qq.com/wwlogin/sso/login?" + q.Encode()
	default:
		p.portalError(w, http.StatusForbidden, "此认证方式不可用。")
		return
	}
	p.mu.Lock()
	for k, v := range p.flows {
		if time.Now().After(v.expires) {
			delete(p.flows, k)
		}
	}
	if len(p.flows) >= 4096 {
		p.mu.Unlock()
		p.portalError(w, http.StatusTooManyRequests, "站点正在处理其他申请，请稍后返回登录页重试。")
		return
	}
	p.flows[state] = f
	p.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: model.PortalCookieName(p.cfg.IngressSite), Value: f.browser, Path: "/", MaxAge: 300, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, dest, http.StatusSeeOther)
}
func (p *Portal) externalIdentity(ctx context.Context, c portalApplications, f portalFlow, code string) (string, error) {
	c.Origin = f.origin
	switch f.method {
	case "wechat":
		return weChatIdentity(ctx, c.wechat, code)
	case "wecom", "wecom-login":
		return p.weComIdentity(ctx, c.PortalConfig, code)
	case "teams":
		if code == "" {
			return "", errors.New("Microsoft 授权已取消或未完成")
		}
		cfg := c.msOAuth()
		token, err := cfg.Exchange(ctx, code, oauth2.VerifierOption(f.verifier))
		if err != nil {
			return "", errors.New("Microsoft 授权码验证失败")
		}
		issuer := "https://login.microsoftonline.com/" + c.TeamsTenant + "/v2.0"
		provider, err := oidc.NewProvider(ctx, issuer)
		if err != nil {
			return "", errors.New("Microsoft 身份服务不可用")
		}
		raw, _ := token.Extra("id_token").(string)
		id, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, raw)
		if err != nil || id.Nonce != f.nonce {
			return "", errors.New("Microsoft 登录凭据无效")
		}
		var claims struct{ OID, TID string }
		if err = id.Claims(&claims); err != nil || !strings.EqualFold(claims.TID, c.TeamsTenant) || !tenantGUID.MatchString(claims.OID) {
			return "", errors.New("企业租户身份无效")
		}
		return "entra:" + strings.ToLower(claims.TID) + ":" + strings.ToLower(claims.OID), nil
	}
	return "", errors.New("此认证方式不可用")
}
func (p *Portal) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	cookie, err := r.Cookie(model.PortalCookieName(p.cfg.IngressSite))
	p.mu.Lock()
	f, ok := p.flows[state]
	valid := len(q["state"]) == 1 && ok && f.origin == requestPortalOrigin(r) && err == nil &&
		cookie.Value == f.browser && time.Now().Before(f.expires) && f.actor == ""
	if valid {
		delete(p.flows, state)
	}
	p.mu.Unlock()
	if !valid {
		p.portalError(w, http.StatusForbidden, "登录请求已失效，请返回终端的网络登录页重新登录。")
		return
	}
	s, ok := p.webSession(r, f.token)
	if !ok || s.state != "pending" || !p.methodAllowed(s, f.token, f.method) {
		p.portalError(w, http.StatusGone, "接入申请已失效。")
		return
	}
	apps, ok := p.sessionApplications(s)
	if !ok {
		p.portalError(w, http.StatusGone, "接入申请已失效。")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	code := q.Get("code")
	if q.Has("error") || len(q["code"]) != 1 {
		code = ""
	}
	actor, err := p.externalIdentity(ctx, apps, f, code)
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		p.render(w, f.token, s, portalpage.View{Method: f.method, Message: err.Error() + "。请重新选择认证方式。"})
		return
	}
	confirm := portalToken()
	f.actor = actor
	p.mu.Lock()
	p.flows[confirm] = f
	p.mu.Unlock()
	if f.method == "wechat" {
		actor = "个人微信"
	}
	p.render(w, f.token, s, portalpage.View{Confirm: confirm, Actor: actor, Method: f.method})
}
func (p *Portal) deliverMail(to, code string) error {
	return p.deliverNotice(to, "Halocta Auth network access code", "Your network access code is "+code+". It expires with this request.")
}

func (p *Portal) deliverNotice(to, subject, body string) error {
	c := p.cfg
	port := c.SMTPPort
	if port == "" {
		port = "587"
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		return err
	}
	sender := maildelivery.Config{Host: c.SMTPHost, Port: number, From: c.SMTPFrom, User: c.SMTPUser, Password: c.SMTPPassword, TLSMode: "starttls"}
	return sender.Send(to, subject, body)
}

func (p *Portal) mailCode(s portalSession, address, code string, send bool) (string, error) {
	addr, err := mail.ParseAddress(address)
	if err != nil || addr.Address != address || strings.ContainsAny(address, "\r\n") {
		return "", errors.New("邮箱地址无效")
	}
	_, domain, _ := strings.Cut(address, "@")
	settings := s.settings(p.deps.Snap.Get())
	allowed := false
	if settings != nil {
		for _, d := range settings.EmailDomains {
			if strings.EqualFold(domain, d) {
				allowed = true
				break
			}
		}
	}
	if settings != nil {
		for _, blocked := range settings.BlockedDomains {
			if strings.EqualFold(domain, blocked) {
				allowed = false
			}
		}
	}
	if !allowed {
		return "", errors.New("此邮箱域未开放接入")
	}
	return p.challenge(s, address, code, send, "email", 5)
}

// One challenge per session. A registration code cannot be used for direct
// access, or for a different form, email address, portal or device.
func (p *Portal) challenge(s portalSession, address, code string, send bool, purpose string, minutes int) (string, error) {
	p.mu.Lock()
	live := p.tokens[s.token]
	if live == nil || live.state != "pending" || !live.validAt(p.deps.Snap.Get(), time.Now()) || live.mailAttempts >= 5 {
		p.mu.Unlock()
		return "", errors.New("申请失效或尝试次数已达上限")
	}
	if send {
		if time.Since(live.mailSent) < time.Minute {
			p.mu.Unlock()
			return "", errors.New("一分钟后可重新发送")
		}
		n, err := rand.Int(rand.Reader, big.NewInt(100000000))
		if err != nil {
			p.mu.Unlock()
			return "", err
		}
		otp := fmt.Sprintf("%08d", n.Int64())
		live.mailSent = time.Now()
		live.mail = address
		live.mailPurpose = purpose
		live.mailCode = otp
		p.mu.Unlock()
		if err = p.sendCode(address, otp); err != nil {
			p.mu.Lock()
			if live.mailCode == otp {
				live.mailCode = ""
			}
			p.mu.Unlock()
			return "", errors.New("验证码邮件发送失败")
		}
		return "", nil
	}
	defer p.mu.Unlock()
	live.mailAttempts++
	if live.mailPurpose != purpose || time.Since(live.mailSent) >= time.Duration(minutes)*time.Minute || live.mail != address || code == "" || subtle.ConstantTimeCompare([]byte(live.mailCode), []byte(code)) != 1 {
		return "", errors.New("邮箱或验证码错误")
	}
	live.mailCode = ""
	return "email:" + address, nil
}
