package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
)

func oauthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	jout(w, map[string]string{"error": code})
}
func subject(a person) string { return base64.RawURLEncoding.EncodeToString(ownerKey(a)) }
func (p *portal) exchange(w http.ResponseWriter, r *http.Request) {
	media, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" || r.ParseForm() != nil {
		oauthError(w, 400, "invalid_request")
		return
	}
	for _, v := range r.PostForm {
		if len(v) != 1 {
			oauthError(w, 400, "invalid_request")
			return
		}
	}
	id, password, basic := r.BasicAuth()
	id, idErr := url.QueryUnescape(id)
	password, passErr := url.QueryUnescape(password)
	client, ok := p.sso.client(r.Context(), id)
	hash := digest(password)
	want, _ := hex.DecodeString(client.SecretHash)
	if !basic || idErr != nil || passErr != nil || !ok || subtle.ConstantTimeCompare(hash[:], want) != 1 {
		w.Header().Set("WWW-Authenticate", `Basic realm="OIDC"`)
		oauthError(w, 401, "invalid_client")
		return
	}
	f := r.PostForm
	if f.Has("client_secret") || f.Has("client_assertion") || (f.Has("client_id") && f.Get("client_id") != id) {
		oauthError(w, 400, "invalid_request")
		return
	}
	if f.Get("grant_type") != "authorization_code" {
		oauthError(w, 400, "unsupported_grant_type")
		return
	}
	verifier := f.Get("code_verifier")
	if !verifierPattern.MatchString(verifier) {
		oauthError(w, 400, "invalid_grant")
		return
	}
	proof := digest(verifier)
	key := digest(f.Get("code"))
	op := p.sso
	var g grant
	exists := p.state.get(r.Context(), "code", key, &g)
	valid := exists && g.Request.Issuer == op.requestIssuer(r) && g.Until.After(time.Now()) && g.Session.Until.After(time.Now()) && g.Request.Client == id && slices.Contains(client.Redirects, g.Request.Redirect) && g.Request.Redirect == f.Get("redirect_uri") && subtle.ConstantTimeCompare([]byte(g.Request.Challenge), []byte(base64.RawURLEncoding.EncodeToString(proof[:]))) == 1
	if valid {
		valid, _ = p.state.consume(r.Context(), "code", key)
	}
	if !valid {
		oauthError(w, 400, "invalid_grant")
		return
	}
	groups, allowed := p.ssoGroups(r.Context(), g.Session)
	if !allowed || !client.allows(g.Session.Source, groups) {
		if err := p.record(r.Context(), g.Session.person, "OIDC · "+client.ID, "denied"); err != nil {
			oauthError(w, 503, "temporarily_unavailable")
			return
		}
		oauthError(w, 400, "invalid_grant")
		return
	}
	now := time.Now()
	exp := now.Add(5 * time.Minute)
	if g.Session.Until.Before(exp) {
		exp = g.Session.Until
	}
	ttl := int(time.Until(exp).Seconds())
	if ttl < 1 {
		oauthError(w, 400, "invalid_grant")
		return
	}
	access := token()
	atHash := sha256.Sum256([]byte(access))
	claims := map[string]any{"iss": g.Request.Issuer, "sub": subject(g.Session.person), "aud": id, "iat": now.Unix(), "exp": exp.Unix(), "auth_time": g.Session.Until.Add(-15 * time.Minute).Unix(), "amr": []string{"pwd"}, "at_hash": base64.RawURLEncoding.EncodeToString(atHash[:16])}
	if g.Session.Second {
		claims["amr"] = []string{"pwd", "otp"}
	}
	if g.Session.FederationRevision > 0 {
		delete(claims, "amr")
		if g.Session.Second {
			claims["amr"] = []string{"otp"}
		}
	}
	if g.Request.Nonce != "" {
		claims["nonce"] = g.Request.Nonce
	}
	if slices.Contains(strings.Fields(g.Request.Scope), "profile") {
		claims["preferred_username"] = g.Session.User
	}
	signed, e := jwt.Signed(op.signer).Claims(claims).Serialize()
	if e != nil {
		oauthError(w, 500, "server_error")
		return
	}
	if e = p.record(r.Context(), g.Session.person, "OIDC · "+client.ID, "success"); e != nil {
		oauthError(w, 500, "server_error")
		return
	}
	g.Until = exp
	if e = p.state.put(r.Context(), "access", digest(access), g, exp); e != nil {
		oauthError(w, 503, "temporarily_unavailable")
		return
	}
	w.Header().Set("Pragma", "no-cache")
	jout(w, map[string]any{"token_type": "Bearer", "expires_in": ttl, "scope": g.Request.Scope, "access_token": access, "id_token": signed})
}
func (p *portal) userinfo(w http.ResponseWriter, r *http.Request) {
	auth := strings.Fields(r.Header.Get("Authorization"))
	var g grant
	ok := false
	if len(auth) == 2 && strings.EqualFold(auth[0], "Bearer") {
		ok = p.state.get(r.Context(), "access", digest(auth[1]), &g)
	}
	if ok && g.Request.Issuer == p.sso.requestIssuer(r) && g.Until.After(time.Now()) {
		c, exists := p.sso.client(r.Context(), g.Request.Client)
		groups, valid := p.ssoGroups(r.Context(), g.Session)
		if exists && valid && c.allows(g.Session.Source, groups) {
			out := map[string]string{"sub": subject(g.Session.person)}
			if slices.Contains(strings.Fields(g.Request.Scope), "profile") {
				out["preferred_username"] = g.Session.User
			}
			jout(w, out)
			return
		}
	}
	w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
	oauthError(w, 401, "invalid_token")
}
