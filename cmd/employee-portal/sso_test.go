package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	bolt "go.etcd.io/bbolt"
	"halocta/internal/adminapi"
	"halocta/internal/model"
	"halocta/internal/store"
)

func TestOIDCConfidentialCodeFlow(t *testing.T) {
	dir := t.TempDir()
	origin := "https://identity.example"
	secret := token()
	id := "desk"
	callback := "https://desk.example/callback"
	write := func(name string, data []byte) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	clients := []ssoClient{{ID: id, Name: "Desk", Launch: "https://desk.example/", Redirects: []string{callback}, SecretHash: fmt.Sprintf("%x", digest(secret)), Sources: []string{"local"}, Groups: []string{"employees"}}}
	raw, _ := json.Marshal(clients)
	write("sso-clients.json", raw)
	key, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	write("sso-signing.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	const directory = `{"users":[{"username":"member","groups":["employees"]},{"username":"other"},{"username":"mfa","groups":["employees"],"mfa_secret":"JBSWY3DPEHPK3PXP"}]}`
	write("directory.json", []byte(directory))
	op, e := loadSSO(dir, origin, nil)
	if e != nil {
		t.Fatal(e)
	}
	db, e := bolt.Open(filepath.Join(dir, "test.db"), 0600, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	p := &portal{origin: origin, sso: op, directory: store.JSONFile{Path: filepath.Join(dir, "directory.json")}, db: db}
	mkSession := func(name string, mfa bool) *http.Cookie {
		id := token()
		v := session{person{name, "local", name}, time.Now().Add(15 * time.Minute), mfa, 0}
		if e := p.state.put(t.Context(), "session", digest(id), v, v.Until); e != nil {
			t.Fatal(e)
		}
		return cookie(id, 900)
	}
	user, other := mkSession("member", false), mkSession("other", false)
	handler := p.routes()
	auth := func(form url.Values, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", oidcPath+"/authorize?"+form.Encode(), nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	verifier := token()
	sum := digest(verifier)
	q := url.Values{"client_id": {id}, "redirect_uri": {callback}, "response_type": {"code"}, "code_challenge_method": {"S256"}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "scope": {"openid profile"}, "nonce": {"rp-nonce"}, "state": {"state-value"}}
	destination := func(w *httptest.ResponseRecorder) *url.URL {
		t.Helper()
		if w.Code != 303 {
			t.Fatalf("expected redirect, got %d", w.Code)
		}
		v, err := url.Parse(w.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	q.Set("redirect_uri", callback+"/different")
	if w := auth(q, user); w.Code != 400 || w.Header().Get("Location") != "" {
		t.Fatal("accepted unregistered redirect")
	}
	q.Set("redirect_uri", callback)
	if destination(auth(q, other)).Query().Get("error") != "access_denied" {
		t.Fatal("group restriction missing")
	}
	if destination(auth(q, mkSession("mfa", false))).Query().Get("error") != "access_denied" {
		t.Fatal("accepted stale password-only session")
	}
	q.Set("prompt", "none")
	if destination(auth(q)).Query().Get("error") != "login_required" {
		t.Fatal("silent login unexpectedly available")
	}
	q.Del("prompt")
	flow := auth(q)
	ref := destination(flow).Query().Get("sso")
	if ref == "" {
		t.Fatal("expected login flow")
	}
	resume := func(cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", oidcPath+"/resume?flow="+ref, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if resume(user).Code != 400 {
		t.Fatal("resumed outside originating browser")
	}
	binder := flow.Result().Cookies()[0]
	redirect := destination(resume(binder, user))
	code := redirect.Query().Get("code")
	if code == "" || redirect.Query().Get("state") != "state-value" || resume(binder, user).Code != 400 {
		t.Fatal("invalid continuation")
	}
	exchange := func(code, pw, proof, uri string) *httptest.ResponseRecorder {
		form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {uri}, "code_verifier": {proof}}
		r := httptest.NewRequest("POST", oidcPath+"/token", strings.NewReader(form.Encode()))
		r.SetBasicAuth(id, pw)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if exchange(code, "wrong", verifier, callback).Code != 401 || exchange(code, secret, token(), callback).Code != 400 || exchange(code, secret, verifier, callback+"/x").Code != 400 {
		t.Fatal("exchange validation failed")
	}
	type tokens struct {
		ID     string `json:"id_token"`
		Access string `json:"access_token"`
	}
	var tok tokens
	w := exchange(code, secret, verifier, callback)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &tok) != nil {
		t.Fatal("exchange failed")
	}
	if exchange(code, secret, verifier, callback).Code != 400 {
		t.Fatal("authorization code reused")
	}
	signed, e := jwt.ParseSigned(tok.ID, []jose.SignatureAlgorithm{jose.RS256})
	if e != nil {
		t.Fatal(e)
	}
	var claims jwt.Claims
	var more struct {
		Nonce string `json:"nonce"`
		User  string `json:"preferred_username"`
	}
	if e = signed.Claims(&key.PublicKey, &claims, &more); e != nil {
		t.Fatal(e)
	}
	if e = claims.Validate(jwt.Expected{Issuer: op.issuer, AnyAudience: jwt.Audience{id}, Time: time.Now()}); e != nil || more.Nonce != "rp-nonce" || more.User != "member" {
		t.Fatal("wrong signed identity", e)
	}
	info := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", oidcPath+"/userinfo", nil)
		r.Header.Set("Authorization", "Bearer "+tok.Access)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	var profile map[string]string
	w = info()
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &profile) != nil || profile["sub"] != claims.Subject {
		t.Fatal("userinfo identity mismatch")
	}
	write("directory.json", []byte(strings.Replace(directory, `"username":"member"`, `"username":"member","disabled":true`, 1)))
	if info().Code != 401 {
		t.Fatal("disabled account still allowed")
	}
}

type managedRegistry struct{ rows []store.SSORegistration }

func (registry *managedRegistry) ActiveSSORegistrations(context.Context, string) ([]store.SSORegistration, error) {
	return registry.rows, nil
}

func TestManagedSSOChecksRegistrationAgainBeforeRedirect(t *testing.T) {
	const callback = "https://desk.example/callback"
	registry := &managedRegistry{rows: []store.SSORegistration{{SSOApplication: model.SSOApplication{ID: "desk", Redirects: []string{callback}}}}}
	op := &oidcProvider{registry: registry}
	if _, ok := op.client(context.Background(), "desk"); !ok {
		t.Fatal("registered client unavailable")
	}
	registry.rows = nil
	p := &portal{sso: op, directory: store.JSONFile{Path: filepath.Join(t.TempDir(), "directory.json")}}
	w := httptest.NewRecorder()
	p.issueCode(w, httptest.NewRequest("GET", oidcPath+"/resume", nil), authRequest{Client: "desk", Redirect: callback}, session{})
	if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
		t.Fatal("redirected to a disabled application")
	}
}

func (r *managedRegistry) SSOIssuer(context.Context) (string, error) { return "", nil }

func TestApplicationDirectoryGroups(t *testing.T) {
	const dn = "CN=Network Admins,OU=Groups,DC=lab,DC=local"
	client := ssoClient{ADGroups: []model.ADGroupRef{{Source: "lab", DN: dn}}}
	for _, test := range []struct {
		source     string
		membership adminapi.DirectoryMemberships
		want       bool
	}{
		{"lab", adminapi.DirectoryMemberships{DirectAD: []string{strings.ToLower(dn)}}, true},
		{"other", adminapi.DirectoryMemberships{DirectAD: []string{dn}}, false},
		{"lab", adminapi.DirectoryMemberships{Mapped: []string{dn}}, false},
		{"lab", adminapi.DirectoryMemberships{DirectAD: []string{"CN=Network Admins,OU=Other,DC=lab,DC=local"}}, false},
		{"lab", adminapi.DirectoryMemberships{}, false},
	} {
		if got := client.allows(test.source, test.membership); got != test.want {
			t.Errorf("allows(%s, %v)=%t", test.source, test.membership, got)
		}
	}
	client.Groups = []string{"staff"}
	if !client.allows("lab", adminapi.DirectoryMemberships{Mapped: []string{"staff"}}) {
		t.Fatal("mapped group should still grant access")
	}
	client.Sources = []string{"other"}
	if client.allows("lab", adminapi.DirectoryMemberships{DirectAD: []string{dn}}) {
		t.Fatal("source restriction bypassed")
	}
}
