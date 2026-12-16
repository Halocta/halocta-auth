// The employee service desk is a confidential relying party. It shares no user
// database, session store, signing keys, or cookie names with the employee portal.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"halocta/internal/brand"
)

//go:embed page.html style.css
var files embed.FS
var page = template.Must(template.ParseFS(files, "page.html"))

type login struct {
	Browser                 [32]byte
	Nonce, Verifier, Return string
	Until                   time.Time
}
type account struct {
	User, Subject, Methods, Time string
	Until                        time.Time
}
type desk struct {
	origin, issuer string
	provider       *oidc.Provider
	oauth          oauth2.Config
	verify         *oidc.IDTokenVerifier
	mu             sync.Mutex
	flows          map[[32]byte]login
	sessions       map[[32]byte]account
}

func random() string {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}
func hash(s string) [32]byte { return sha256.Sum256([]byte(s)) }
func setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/desk/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: age})
}
func storedCookie(r *http.Request, name string) [32]byte {
	c, e := r.Cookie(name)
	if e != nil {
		return [32]byte{}
	}
	return hash(c.Value)
}
func (d *desk) clean(now time.Time) {
	for k, f := range d.flows {
		if !f.Until.After(now) {
			delete(d.flows, k)
		}
	}
	for k, s := range d.sessions {
		if !s.Until.After(now) {
			delete(d.sessions, k)
		}
	}
}
func (d *desk) open(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.clean(time.Now())
	a, ok := d.sessions[storedCookie(r, "halocta_desk_session")]
	d.mu.Unlock()
	if ok {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		page.ExecuteTemplate(w, "page.html", struct {
			account
			Issuer string
			Detail bool
		}{a, d.issuer, r.URL.Path == "/desk/account"})
		return
	}
	browser := storedCookie(r, "halocta_desk_browser")
	if browser == ([32]byte{}) {
		v := random()
		setCookie(w, "halocta_desk_browser", v, 600)
		browser = hash(v)
	}
	state := random()
	f := login{browser, random(), oauth2.GenerateVerifier(), r.URL.Path, time.Now().Add(5 * time.Minute)}
	d.mu.Lock()
	if len(d.flows) >= 4096 {
		d.mu.Unlock()
		http.Error(w, "请稍后重试", 503)
		return
	}
	d.flows[hash(state)] = f
	d.mu.Unlock()
	http.Redirect(w, r, d.oauth.AuthCodeURL(state, oidc.Nonce(f.Nonce), oauth2.S256ChallengeOption(f.Verifier)), 303)
}
func (d *desk) callback(w http.ResponseWriter, r *http.Request) {
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil || len(q["state"]) != 1 {
		http.Error(w, "登录请求无效", 400)
		return
	}
	k := hash(q.Get("state"))
	d.mu.Lock()
	f, ok := d.flows[k]
	if ok && f.Browser == storedCookie(r, "halocta_desk_browser") {
		delete(d.flows, k)
	} else {
		ok = false
	}
	d.mu.Unlock()
	if !ok || !f.Until.After(time.Now()) {
		http.Error(w, "登录已过期，请从应用重新进入", 400)
		return
	}
	if q.Has("error") {
		http.Error(w, "此账号未获应用授权，或登录未完成", 403)
		return
	}
	if len(q["code"]) != 1 {
		http.Error(w, "登录请求缺少授权码", 400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	a, e := d.identify(ctx, q.Get("code"), f)
	if e != nil {
		http.Error(w, "无法验证登录结果，请重新打开应用", 401)
		return
	}
	id := random()
	d.mu.Lock()
	d.sessions[hash(id)] = a
	d.mu.Unlock()
	setCookie(w, "halocta_desk_session", id, int(time.Until(a.Until).Seconds()))
	http.Redirect(w, r, f.Return, 303)
}
func (d *desk) identify(ctx context.Context, code string, f login) (account, error) {
	var a account
	bad := errors.New("invalid identity response")
	tok, e := d.oauth.Exchange(ctx, code, oauth2.VerifierOption(f.Verifier))
	if e != nil {
		return a, e
	}
	raw, _ := tok.Extra("id_token").(string)
	id, e := d.verify.Verify(ctx, raw)
	if e != nil {
		return a, e
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(f.Nonce)) != 1 || id.Subject == "" || id.VerifyAccessToken(tok.AccessToken) != nil {
		return a, bad
	}
	var claims struct {
		AMR      []string `json:"amr"`
		AuthTime int64    `json:"auth_time"`
	}
	if e = id.Claims(&claims); e != nil {
		return a, e
	}
	ui, e := d.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok))
	if e != nil {
		return a, e
	}
	if ui.Subject != id.Subject {
		return a, bad
	}
	var profile struct {
		User string `json:"preferred_username"`
	}
	if e = ui.Claims(&profile); e != nil || profile.User == "" {
		return a, bad
	}
	methods := strings.Join(claims.AMR, " + ")
	methods = strings.NewReplacer("pwd", "密码", "otp", "验证码").Replace(methods)
	return account{profile.User, id.Subject, methods, time.Unix(claims.AuthTime, 0).UTC().Format("2006-01-02 15:04 UTC"), id.Expiry}, nil
}
func main() {
	origin := os.Getenv("DEMO_ORIGIN")
	issuer := os.Getenv("DEMO_ISSUER")
	client := os.Getenv("DEMO_CLIENT_ID")
	path := os.Getenv("DEMO_SECRET_FILE")
	for _, raw := range []string{origin, issuer} {
		u, e := url.Parse(raw)
		if e != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			log.Fatal("configure absolute HTTPS endpoints")
		}
	}
	secret, e := os.ReadFile(path)
	if e != nil || len(strings.TrimSpace(string(secret))) < 32 || client == "" {
		log.Fatal("configure confidential client credentials")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	p, e := oidc.NewProvider(ctx, issuer)
	cancel()
	if e != nil {
		log.Fatal("OIDC discovery failed: ", e)
	}
	endpoint := p.Endpoint()
	endpoint.AuthStyle = oauth2.AuthStyleInHeader
	d := desk{origin: origin, issuer: issuer, provider: p, oauth: oauth2.Config{ClientID: client, ClientSecret: strings.TrimSpace(string(secret)), Endpoint: endpoint, RedirectURL: origin + "/desk/callback", Scopes: []string{oidc.ScopeOpenID, "profile"}}, verify: p.Verifier(&oidc.Config{ClientID: client, SupportedSigningAlgs: []string{"RS256"}}), flows: make(map[[32]byte]login), sessions: make(map[[32]byte]account)}
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/desk/", 303) })
	m.HandleFunc("GET /desk/{$}", d.open)
	m.HandleFunc("GET /desk/account", d.open)
	m.HandleFunc("GET /desk/callback", d.callback)
	m.HandleFunc("GET /desk/style.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css")
		raw, _ := files.ReadFile("style.css")
		fmt.Fprintln(w, brand.ThemeCSS)
		w.Write(raw)
	})
	m.HandleFunc("POST /desk/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != origin {
			http.Error(w, "来源无效", 403)
			return
		}
		d.mu.Lock()
		delete(d.sessions, storedCookie(r, "halocta_desk_session"))
		d.mu.Unlock()
		setCookie(w, "halocta_desk_session", "", -1)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>已退出 · 员工服务台</title><link rel="stylesheet" href="/desk/style.css"><main><h1>已退出员工服务台</h1><p>员工门户会话仍有效时，可再次使用单点登录。</p><a class="primary-link" href="/desk/">重新登录服务台</a></main></html>`))
	})
	addr := os.Getenv("DEMO_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8094"
	}
	server := http.Server{Addr: addr, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 45 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		if r.URL.Path == "/desk/callback" {
			w.Header().Set("Referrer-Policy", "no-referrer")
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		m.ServeHTTP(w, r)
	})}
	log.Fatal(server.ListenAndServe())
}
