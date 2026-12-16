package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"time"

	"github.com/go-jose/go-jose/v4"
	"halocta/internal/adminapi"
	"halocta/internal/model"
	"halocta/internal/store"
)

const oidcPath = base + "oidc"

type ssoClient struct {
	AllowLongRelayPath *bool  `json:"saml_allow_long_relay_path,omitempty"`
	UsernameAttribute  string `json:"saml_username_attribute,omitempty"`
	Protocol, Metadata string
	Icon               string             `json:"icon,omitempty"`
	ID                 string             `json:"id"`
	Name               string             `json:"name"`
	Launch             string             `json:"launch_url"`
	Redirects          []string           `json:"redirect_uris"`
	SecretHash         string             `json:"secret_sha256"`
	Sources            []string           `json:"sources"`
	Groups             []string           `json:"groups"`
	ADGroups           []model.ADGroupRef `json:"ad_groups,omitempty"`
}
type authRequest struct{ Client, Redirect, Challenge, State, Nonce, Scope, Issuer string }
type loginFlow struct {
	SAML              *samlApplicationFlow
	ForceLogin        bool
	Request           authRequest
	Browser, Previous [32]byte
	Until             time.Time
}
type grant struct {
	Request authRequest
	Session session
	Until   time.Time
}
type oidcProvider struct {
	samlKey  *rsa.PrivateKey
	samlCert *x509.Certificate
	issuer   string
	clients  []ssoClient
	registry ssoRegistry
	public   jose.JSONWebKey
	signer   jose.Signer
}

var verifierPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

type ssoRegistry interface {
	SSOIssuer(context.Context) (string, error)
	ActiveSSORegistrations(context.Context, string) ([]store.SSORegistration, error)
}

func readFileClients(dir string) ([]ssoClient, error) {
	raw, e := os.ReadFile(filepath.Join(dir, "sso-clients.json"))
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var clients []ssoClient
	if e = json.Unmarshal(raw, &clients); e != nil {
		return nil, e
	}
	ids := map[string]bool{}
	for _, c := range clients {
		a := model.SSOApplication{ID: c.ID, Name: c.Name, Launch: c.Launch, Redirects: c.Redirects, Sources: c.Sources, Groups: c.Groups, ADGroups: c.ADGroups}
		secret, err := hex.DecodeString(c.SecretHash)
		if a.Validate() != nil || ids[c.ID] || err != nil || len(secret) != 32 {
			return nil, fmt.Errorf("invalid OIDC client configuration for %q", c.ID)
		}
		ids[c.ID] = true
	}
	return clients, nil
}

// Publish a new installation's private key atomically. Concurrent starters read the winner.
func initialSigningKey(dir string) error {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sso-key-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = pem.Encode(tmp, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	err = os.Link(tmp.Name(), filepath.Join(dir, "sso-signing.key"))
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	return err
}
func loadSSO(dir, origin string, registry ssoRegistry) (*oidcProvider, error) {
	var clients []ssoClient
	if registry == nil {
		var err error
		clients, err = readFileClients(dir)
		if err != nil || len(clients) == 0 {
			return nil, err
		}
	} else {
		if _, err := registry.ActiveSSORegistrations(context.Background(), ""); err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(dir, "sso-signing.key")); errors.Is(err, os.ErrNotExist) {
			if _, managed := os.Stat(filepath.Join(dir, "sso-managed")); managed == nil {
				return nil, errors.New("managed SSO signing key is missing; restore the original key")
			}
			if err := initialSigningKey(dir); err != nil {
				return nil, err
			}
		}
	}
	return loadSigningProvider(dir, origin, registry, clients)
}

func loadSigningProvider(dir, origin string, registry ssoRegistry, clients []ssoClient) (*oidcProvider, error) {
	raw, e := os.ReadFile(filepath.Join(dir, "sso-signing.key"))
	if e != nil {
		return nil, e
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("invalid OIDC signing key")
	}
	parsed, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, e
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, errors.New("OIDC requires a dedicated RSA signing key of at least 2048 bits")
	}
	pub := jose.JSONWebKey{Key: &key.PublicKey, Use: "sig", Algorithm: "RS256"}
	thumb, e := pub.Thumbprint(crypto.SHA256)
	if e != nil {
		return nil, e
	}
	pub.KeyID = base64.RawURLEncoding.EncodeToString(thumb)
	signer, e := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", pub.KeyID))
	if e != nil {
		return nil, e
	}
	sk, sc, e := samlCredential(dir)
	if e != nil {
		return nil, e
	}
	return &oidcProvider{samlKey: sk, samlCert: sc, issuer: origin + oidcPath, clients: clients, registry: registry, signer: signer, public: pub}, nil
}
func (s *oidcProvider) registrations(ctx context.Context, id string) ([]ssoClient, error) {
	if s.registry == nil {
		return s.clients, nil
	}
	regs, err := s.registry.ActiveSSORegistrations(ctx, id)
	if err != nil {
		return nil, err
	}
	clients := make([]ssoClient, 0, len(regs))
	for _, r := range regs {
		clients = append(clients, ssoClient{Protocol: r.Protocol, AllowLongRelayPath: r.AllowLongRelayPath, UsernameAttribute: r.UsernameAttribute, Metadata: r.Metadata, Icon: r.Icon, ID: r.ID, Name: r.Name, Launch: r.Launch, Redirects: r.Redirects, SecretHash: r.SecretHash, Sources: r.Sources, Groups: r.Groups, ADGroups: r.ADGroups})
	}
	return clients, nil
}
func (s *oidcProvider) client(ctx context.Context, id string) (ssoClient, bool) {
	if id == "" {
		return ssoClient{}, false
	}
	clients, err := s.registrations(ctx, id)
	if err != nil {
		return ssoClient{}, false
	}
	for _, c := range clients {
		if c.ID == id && c.Protocol != "saml" {
			return c, true
		}
	}
	return ssoClient{}, false
}

type issuerContextKey struct{}

func (s *oidcProvider) activeIssuer(ctx context.Context) (string, error) {
	if s.registry != nil {
		v, err := s.registry.SSOIssuer(ctx)
		if err != nil {
			return "", err
		}
		if v != "" {
			if !model.ValidSSOIssuer(v) {
				return "", errors.New("invalid issuer")
			}
			return v, nil
		}
	}
	return s.issuer, nil
}
func (s *oidcProvider) requestIssuer(r *http.Request) string {
	if v, ok := r.Context().Value(issuerContextKey{}).(string); ok {
		return v
	}
	return s.issuer
}
func (p *portal) registerSSO(m *http.ServeMux) {
	s := p.sso
	m.HandleFunc("GET "+oidcPath+"/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		issuer := s.requestIssuer(r)
		jout(w, map[string]any{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "userinfo_endpoint": issuer + "/userinfo", "jwks_uri": issuer + "/keys",
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code"}, "response_modes_supported": []string{"query"}, "scopes_supported": []string{"openid", "profile"}, "subject_types_supported": []string{"public"}, "id_token_signing_alg_values_supported": []string{"RS256"}, "token_endpoint_auth_methods_supported": []string{"client_secret_basic"}, "code_challenge_methods_supported": []string{"S256"}, "claims_supported": []string{"iss", "sub", "aud", "exp", "iat", "auth_time", "amr", "nonce", "preferred_username", "at_hash"}, "claims_parameter_supported": false, "request_parameter_supported": false, "request_uri_parameter_supported": false,
		})
	})
	m.HandleFunc("GET "+oidcPath+"/keys", func(w http.ResponseWriter, r *http.Request) {
		jout(w, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{s.public}})
	})
	m.HandleFunc("GET "+oidcPath+"/authorize", p.authorize)
	m.HandleFunc("GET "+oidcPath+"/resume", p.resumeOIDC)
	m.HandleFunc("POST "+oidcPath+"/token", p.exchange)
	m.HandleFunc("GET "+oidcPath+"/userinfo", p.userinfo)
	m.HandleFunc("GET "+base+"api/applications", p.applications)
}
func (p *portal) ssoGroups(ctx context.Context, s session) (adminapi.DirectoryMemberships, bool) {
	if !p.methodAllowed(ctx, s.Source, s.FederationRevision) {
		return adminapi.DirectoryMemberships{}, false
	}
	a, f, groups, e := adminapi.DirectoryAccountGroups(ctx, p.directory, s.Source, s.User, nil)
	return groups, e == nil && a.Principal == s.Principal && f != model.MFAUnavailable && (f == "" || s.Second)
}
func (c ssoClient) allows(source string, groups adminapi.DirectoryMemberships) bool {
	if len(c.Sources) > 0 && !slices.Contains(c.Sources, source) {
		return false
	}
	if len(c.Groups) == 0 && len(c.ADGroups) == 0 {
		return true
	}
	for _, ref := range c.ADGroups {
		if ref.Source == source && slices.ContainsFunc(groups.DirectAD, func(dn string) bool { return strings.EqualFold(dn, ref.DN) }) {
			return true
		}
	}
	for _, g := range groups.Mapped {
		if slices.Contains(c.Groups, g) {
			return true
		}
	}
	return false
}
func (p *portal) applications(w http.ResponseWriter, r *http.Request) {
	s, ok := p.who(r)
	if !ok {
		http.Error(w, "请重新登录", 401)
		return
	}
	groups, ok := p.ssoGroups(r.Context(), s)
	if !ok {
		http.Error(w, "身份状态已变化", 403)
		return
	}
	apps := []map[string]string{}
	clients, err := p.sso.registrations(r.Context(), "")
	if err != nil {
		http.Error(w, "应用目录暂时不可用", 503)
		return
	}
	for _, c := range clients {
		if c.Launch != "" && c.allows(s.Source, groups) {
			apps = append(apps, map[string]string{"id": c.ID, "name": c.Name, "url": c.Launch, "icon": c.Icon})
		}
	}
	jout(w, apps)
}
func redirectOIDC(w http.ResponseWriter, r *http.Request, a authRequest, code, value string) {
	u, _ := url.Parse(a.Redirect)
	q := u.Query()
	q.Set(code, value)
	if a.State != "" {
		q.Set("state", a.State)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}
func digest(v string) [32]byte { return sha256.Sum256([]byte(v)) }
func cookieHash(r *http.Request, name string) [32]byte {
	c, e := r.Cookie(name)
	if e != nil {
		return [32]byte{}
	}
	return digest(c.Value)
}
func (p *portal) authorize(w http.ResponseWriter, r *http.Request) {
	q, e := url.ParseQuery(r.URL.RawQuery)
	if e != nil || len(r.URL.RawQuery) > 8192 {
		http.Error(w, "invalid authorization request", 400)
		return
	}
	for _, v := range q {
		if len(v) != 1 {
			http.Error(w, "duplicate authorization parameter", 400)
			return
		}
	}
	c, ok := p.sso.client(r.Context(), q.Get("client_id"))
	if !ok || !slices.Contains(c.Redirects, q.Get("redirect_uri")) {
		http.Error(w, "应用或回调地址未注册", 400)
		return
	}
	a := authRequest{c.ID, q.Get("redirect_uri"), q.Get("code_challenge"), q.Get("state"), q.Get("nonce"), q.Get("scope"), p.sso.requestIssuer(r)}
	fail := func(reason string) { redirectOIDC(w, r, a, "error", reason) }
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type")
		return
	}
	scopes := strings.Fields(a.Scope)
	if !slices.Contains(scopes, "openid") || slices.ContainsFunc(scopes, func(s string) bool { return s != "openid" && s != "profile" }) {
		fail("invalid_scope")
		return
	}
	ch, e := base64.RawURLEncoding.Strict().DecodeString(a.Challenge)
	if e != nil || len(ch) != 32 || q.Get("code_challenge_method") != "S256" || q.Has("request") || q.Has("request_uri") || q.Has("claims") || (q.Has("response_mode") && q.Get("response_mode") != "query") {
		fail("invalid_request")
		return
	}
	prompt := q.Get("prompt")
	if prompt != "" && prompt != "none" && prompt != "login" {
		fail("invalid_request")
		return
	}
	s, logged := p.who(r)
	fresh := logged && prompt != "login"
	if q.Has("max_age") {
		n, e := strconv.ParseUint(q.Get("max_age"), 10, 32)
		if e != nil {
			fail("invalid_request")
			return
		}
		fresh = fresh && n > 0 && time.Since(s.Until.Add(-15*time.Minute)).Seconds() <= float64(n)
	}
	if fresh {
		p.issueCode(w, r, a, s)
		return
	}
	if prompt == "none" {
		fail("login_required")
		return
	}
	p.beginApplicationLogin(w, r, loginFlow{ForceLogin: prompt == "login" || q.Has("max_age"), Request: a})
}
func (p *portal) beginApplicationLogin(w http.ResponseWriter, r *http.Request, flow loginFlow) {
	browser := cookieHash(r, "halocta_sso_browser")
	if browser == ([32]byte{}) {
		raw := token()
		ck := cookie(raw, 600)
		ck.Name = "halocta_sso_browser"
		ck.Path = oidcPath
		ck.SameSite = http.SameSiteLaxMode
		http.SetCookie(w, ck)
		browser = digest(raw)
	}
	id := token()
	flow.Browser = browser
	flow.Previous = cookieHash(r, "halocta_employee")
	flow.Until = time.Now().Add(5 * time.Minute)
	if e := p.state.put(r.Context(), "flow", digest(id), flow, flow.Until); e != nil {
		http.Error(w, "登录状态存储不可用", 503)
		return
	}
	entry := base
	if flow.SAML != nil && flow.SAML.PublicPath {
		entry = "/sso/login"
	}
	http.Redirect(w, r, entry+"?sso="+id, http.StatusSeeOther)
}
func (p *portal) resumeOIDC(w http.ResponseWriter, r *http.Request) {
	id := digest(r.URL.Query().Get("flow"))
	s, ok := p.who(r)
	var f loginFlow
	found := p.state.get(r.Context(), "flow", id, &f)
	valid := ok && found && f.Until.After(time.Now()) && f.Browser == cookieHash(r, "halocta_sso_browser") && f.Previous != cookieHash(r, "halocta_employee")
	if valid && f.ForceLogin {
		valid = !s.Until.Add(-15 * time.Minute).Before(f.Until.Add(-5 * time.Minute))
	}
	if valid {
		valid, _ = p.state.consume(r.Context(), "flow", id)
	}
	if !valid {
		http.Error(w, "单点登录请求已失效，请从应用重新打开。", 400)
		return
	}
	if f.SAML != nil {
		p.issueSAML(w, r, f.SAML, s)
		return
	}
	p.issueCode(w, r, f.Request, s)
}
func (p *portal) issueCode(w http.ResponseWriter, r *http.Request, a authRequest, s session) {
	groups, valid := p.ssoGroups(r.Context(), s)
	c, exists := p.sso.client(r.Context(), a.Client)
	if a.Issuer != p.sso.requestIssuer(r) || !exists || !slices.Contains(c.Redirects, a.Redirect) {
		http.Error(w, "应用或回调地址未注册", 400)
		return
	}
	if !valid || !c.allows(s.Source, groups) {
		if err := p.record(r.Context(), s.person, "OIDC · "+c.ID, "denied"); err != nil {
			redirectOIDC(w, r, a, "error", "temporarily_unavailable")
			return
		}
		redirectOIDC(w, r, a, "error", "access_denied")
		return
	}
	raw := token()
	g := grant{a, s, time.Now().Add(time.Minute)}
	if e := p.state.put(r.Context(), "code", digest(raw), g, g.Until); e != nil {
		redirectOIDC(w, r, a, "error", "temporarily_unavailable")
		return
	}
	redirectOIDC(w, r, a, "code", raw)
}
