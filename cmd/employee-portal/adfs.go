package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
	"halocta/internal/adminapi"
	"halocta/internal/model"
)

const adfsPath = base + "federation/adfs/"

type adfsDirectory interface {
	ADFS(context.Context, bool) (model.ADFSConnection, error)
}
type adfsLogin struct {
	Browser                           [32]byte
	Nonce, Verifier, Return, Callback string
	Revision                          int64
	Until                             time.Time
}

var flowID = regexp.MustCompile(`^[a-zA-Z0-9_-]{43}$`)

func (p *portal) federation(ctx context.Context, secret bool) (model.ADFSConnection, error) {
	if p.sso != nil {
		if db, ok := p.directory.(adfsDirectory); ok {
			return db.ADFS(ctx, secret)
		}
	}
	return model.ADFSConnection{}, nil
}
func (p *portal) methodAllowed(ctx context.Context, source string, revision int64) bool {
	cfg, err := p.federation(ctx, false)
	if err != nil {
		return false
	}
	if cfg.Enabled && cfg.Source == source {
		return cfg.Revision == revision && revision > 0
	}
	return revision == 0
}
func adfsClient(config model.ADFSConnection) (*http.Client, error) {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if config.CA != "" && !roots.AppendCertsFromPEM([]byte(config.CA)) {
		return nil, errors.New("invalid CA")
	}
	return &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, DisableKeepAlives: true, MaxResponseHeaderBytes: 64 << 10}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
func adfsProvider(ctx context.Context, c model.ADFSConnection, callback string) (*oidc.Provider, *oauth2.Config, error) {
	if err := c.Validate(); err != nil {
		return nil, nil, err
	}
	provider, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, nil, err
	}
	var endpoints struct {
		Keys string `json:"jwks_uri"`
	}
	if err = provider.Claims(&endpoints); err != nil {
		return nil, nil, err
	}
	issuer, _ := url.Parse(c.Issuer)
	ep := provider.Endpoint()
	for _, raw := range []string{ep.AuthURL, ep.TokenURL, endpoints.Keys} {
		u, e := url.Parse(raw)
		if e != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || !strings.EqualFold(u.Host, issuer.Host) {
			return nil, nil, errors.New("invalid AD FS endpoint")
		}
	}
	ep.AuthStyle = oauth2.AuthStyleInParams
	return provider, &oauth2.Config{ClientID: c.ClientID, ClientSecret: c.Secret, Endpoint: ep, RedirectURL: callback, Scopes: []string{"openid", "allatclaims"}}, nil
}
func adfsCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: "__Secure-halocta_adfs", Value: value, Path: adfsPath, HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode, MaxAge: age}
}
func (p *portal) adfsStart(w http.ResponseWriter, r *http.Request) {
	cfg, err := p.federation(r.Context(), false)
	if err != nil || !cfg.Enabled {
		http.Error(w, "AD FS 尚未启用", 503)
		return
	}
	issuer, err := p.sso.activeIssuer(r.Context())
	if err != nil {
		http.Error(w, "签发者不可用", 503)
		return
	}
	origin := strings.TrimSuffix(issuer, oidcPath)
	if "https://"+r.Host != origin {
		http.Error(w, "请从已配置的门户域名打开单点登录", 400)
		return
	}
	cb := origin + adfsPath + "callback"
	ret := r.URL.Query().Get("sso")
	force := false
	if ret != "" {
		var flow loginFlow
		ok := p.state.get(r.Context(), "flow", digest(ret), &flow)
		// The downstream browser cookie is scoped to /employee/oidc; resume validates it.
		if !flowID.MatchString(ret) || !ok || !flow.Until.After(time.Now()) {
			http.Error(w, "应用登录已过期", 400)
			return
		}
		force = flow.ForceLogin
	}
	browser, state := token(), token()
	f := adfsLogin{digest(browser), token(), oauth2.GenerateVerifier(), ret, cb, cfg.Revision, time.Now().Add(5 * time.Minute)}
	var dest string
	if cfg.Protocol == "saml" {
		sp, e := p.sso.upstreamSAML(issuer, cfg.Metadata)
		if e != nil {
			http.Error(w, "SAML 信任配置无效", 503)
			return
		}
		sp.ForceAuthn = &force
		dest, f.Nonce, err = samlRedirect(sp, state)
		if err != nil {
			http.Error(w, "无法生成 SAML 登录请求", 503)
			return
		}
		f.Callback = sp.AcsURL.String()
	} else {
		client, err := adfsClient(cfg)
		if err != nil {
			http.Error(w, "AD FS 信任配置无效", 503)
			return
		}
		_, config, err := adfsProvider(oidc.ClientContext(r.Context(), client), cfg, f.Callback)
		if err != nil {
			http.Error(w, "无法验证 AD FS 自动发现文档，请检查地址和 CA", 502)
			return
		}
		opts := []oauth2.AuthCodeOption{oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier), oauth2.SetAuthURLParam("response_mode", "form_post"), oauth2.SetAuthURLParam("resource", cfg.Resource)}
		if force {
			opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
		}
		dest = config.AuthCodeURL(state, opts...)
	}
	if e := p.state.put(r.Context(), "federation", digest(state), f, f.Until); e != nil {
		http.Error(w, "联合登录状态不可用", 503)
		return
	}
	http.SetCookie(w, adfsCookie(browser, 300))
	http.Redirect(w, r, dest, 303)
}
func (p *portal) adfsCallback(w http.ResponseWriter, r *http.Request) {
	samlMode := r.URL.Path == adfsPath+"saml/acs"
	stateKey, responseKey := "state", "code"
	if samlMode {
		stateKey, responseKey = "RelayState", "SAMLResponse"
	}
	if r.URL.RawQuery != "" || r.ParseForm() != nil || len(r.PostForm[stateKey]) != 1 || len(r.PostForm[responseKey]) != 1 || r.PostForm.Has("error") {
		http.Error(w, "AD FS 登录未完成，请从应用重新进入", 400)
		return
	}
	k := digest(r.PostForm.Get(stateKey))
	c, err := r.Cookie("__Secure-halocta_adfs")
	if err != nil {
		http.Error(w, "登录请求已失效", 400)
		return
	}
	var f adfsLogin
	ok := p.state.get(r.Context(), "federation", k, &f) && f.Browser == digest(c.Value)
	if ok {
		ok, _ = p.state.consume(r.Context(), "federation", k)
	}
	if !ok || !f.Until.After(time.Now()) {
		http.Error(w, "登录请求已失效", 400)
		return
	}
	http.SetCookie(w, adfsCookie("", -1))
	cfg, err := p.federation(r.Context(), true)
	if err != nil || !cfg.Enabled || cfg.Revision != f.Revision || (cfg.Protocol == "saml") != samlMode {
		http.Error(w, "联合信任已变更，请重新登录", 403)
		return
	}
	issuer, err := p.sso.activeIssuer(r.Context())
	if err != nil || strings.TrimSuffix(issuer, oidcPath)+r.URL.Path != f.Callback || "https://"+r.Host+r.URL.Path != f.Callback {
		http.Error(w, "回调地址已变更，请重新登录", 403)
		return
	}
	if samlMode {
		sam, sid, e := p.sso.samlIdentity(issuer, cfg.Metadata, f.Nonce, r.PostForm.Get(responseKey))
		if e != nil {
			http.Error(w, "SAML 身份响应验证失败", 401)
			return
		}
		p.completeFederation(w, r, cfg, f, sam, sid)
		return
	}
	client, err := adfsClient(cfg)
	if err != nil {
		http.Error(w, "AD FS 信任配置无效", 503)
		return
	}
	ctx, cancel := context.WithTimeout(oidc.ClientContext(r.Context(), client), 15*time.Second)
	defer cancel()
	provider, conf, err := adfsProvider(ctx, cfg, f.Callback)
	if err != nil {
		http.Error(w, "无法验证 AD FS 元数据", 502)
		return
	}
	tok, err := conf.Exchange(ctx, r.PostForm.Get("code"), oauth2.VerifierOption(f.Verifier))
	if err != nil {
		http.Error(w, "AD FS 授权码交换失败", 401)
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := provider.VerifierContext(ctx, &oidc.Config{ClientID: cfg.ClientID, SupportedSigningAlgs: []string{"RS256"}}).Verify(ctx, raw)
	if err != nil || id.Subject == "" || subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(f.Nonce)) != 1 {
		http.Error(w, "AD FS 身份令牌无效", 401)
		return
	}
	var claims struct {
		SAM   string `json:"halocta_sam"`
		SID   string `json:"halocta_sid"`
		Party string `json:"azp"`
	}
	if id.Claims(&claims) != nil || claims.SAM == "" || claims.SID == "" || (claims.Party != "" && claims.Party != cfg.ClientID) || (len(id.Audience) > 1 && claims.Party != cfg.ClientID) {
		http.Error(w, "AD FS 令牌缺少有效的账号声明", 403)
		return
	}
	p.completeFederation(w, r, cfg, f, claims.SAM, claims.SID)
}
func (p *portal) completeFederation(w http.ResponseWriter, r *http.Request, cfg model.ADFSConnection, f adfsLogin, sam, sid string) {
	a, factor, err := adminapi.IdentifyDirectoryAccount(r.Context(), p.directory, cfg.Source, sam, nil)
	if err != nil || a.Principal != sid || factor == model.MFAUnavailable {
		http.Error(w, "此域账号未获准登录", 403)
		return
	}
	owner := person{a.Username, a.Source, a.Principal}
	target := base
	if factor != "" {
		if !p.beginStep(w, r, owner, factor, cfg.Revision) {
			return
		}
		target += "?adfs_step=1"
		if f.Return != "" {
			target += "&sso=" + url.QueryEscape(f.Return)
		}
	} else {
		if !p.issueSession(r.Context(), w, owner, false, cfg.Revision) {
			return
		}
		if f.Return != "" {
			target = oidcPath + "/resume?flow=" + url.QueryEscape(f.Return)
		}
	}
	http.Redirect(w, r, target, 303)
}
