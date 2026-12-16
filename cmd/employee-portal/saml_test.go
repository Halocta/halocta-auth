package main

import (
	"encoding/base64"
	"encoding/xml"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	bolt "go.etcd.io/bbolt"
	"halocta/internal/model"
	"halocta/internal/store"
)

func TestSAMLLoginRelayLimits(t *testing.T) {
	short := strings.Repeat("x", 80)
	path := "/" + strings.Repeat("a", 2047)
	for _, tc := range []struct {
		name, relay string
		allowed     bool
	}{
		{"empty", "", true},
		{"ordinary opaque state", short, true},
		{"first extended byte", "/" + short, true},
		{"app path", "/ng/配置?query=ab%20cd&view=" + short, true},
		{"extended boundary", path, true},
		{"extended too long", path + "b", false},
		{"bytes not characters", "/" + strings.Repeat("页", 683), false},
		{"opaque long", "a" + short, false},
		{"absolute URL", "https://other.example/" + short, false},
		{"authority", "//other.example/" + short, false},
		{"escaped authority", "/%2fother.example/" + short, false},
		{"double escaped authority", "/%252fother.example/" + short, false},
		{"backslash", "/\\other.example/" + short, false},
		{"escaped backslash", "/%5Cother.example/" + short, false},
		{"control", "/%09/" + short, false},
		{"invalid utf8", "/" + short + "\xff", false},
		{"nul", "/" + short + "\x00", false},
		{"newline in query", "/ng/?q=" + short + "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, setting := range []*bool{nil, new(true), new(false)} {
				c := ssoClient{AllowLongRelayPath: setting}
				strict := setting != nil && !*setting
				want := tc.allowed && (!strict || len(tc.relay) <= 80)
				msg := c.samlLoginRelayError(tc.relay)
				if (msg == "") != want || strings.Contains(msg, short) {
					t.Fatalf("strict=%t default=%t unexpected validation result %q", strict, setting == nil, msg)
				}
			}
		})
	}
}

func TestSAMLRelayPathSettingIsPerApplication(t *testing.T) {
	op := &oidcProvider{registry: &managedRegistry{rows: []store.SSORegistration{
		{SSOApplication: model.SSOApplication{ID: "gateway", Protocol: "saml", AllowLongRelayPath: new(true)}},
		{SSOApplication: model.SSOApplication{ID: "desk", Protocol: "saml"}},
		{SSOApplication: model.SSOApplication{ID: "strict", Protocol: "saml", AllowLongRelayPath: new(false)}},
	}}}
	p := portal{sso: op}
	for _, app := range []string{"gateway", "desk", "strict"} {
		c, ok := p.samlApp(httptest.NewRequest("GET", "/", nil), app)
		if !ok || (c.samlLoginRelayError("/apps/"+strings.Repeat("x", 90)) == "") != (app != "strict") {
			t.Fatalf("wrong setting for %s", app)
		}
	}
}

func TestSAMLFederatedLoginAndApplication(t *testing.T) {
	verifySAMLApplication(t, nil, nil, false, "")
	verifySAMLApplication(t, nil, nil, true, "username")
	verifySAMLApplication(t, nil, nil, true, "LoginName")
}

func TestClusterSAMLContinuation(t *testing.T) {
	first, second := testClusterNodes(t)
	verifySAMLApplication(t, first, second, true, "username")
}

func verifySAMLApplication(t *testing.T, firstNode, secondNode *ssoRuntime, public bool, usernameAttribute string) {
	dir := t.TempDir()
	k, cert, e := samlCredential(dir)
	if e != nil {
		t.Fatal(e)
	}
	issuer := "https://portal.example/employee/oidc"
	op := &oidcProvider{issuer: issuer, samlKey: k, samlCert: cert}
	sp, e := op.upstreamSAML(issuer, "")
	if e != nil {
		t.Fatal(e)
	}
	sp.SloURL = url.URL{Scheme: "https", Host: "sp.example", Path: "/logout"}
	sp.LogoutBindings = []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding}
	xmlSP, e := xml.Marshal(sp.Metadata())
	if e != nil {
		t.Fatal(e)
	}
	c := ssoClient{ID: "desk", Protocol: "saml", Metadata: string(xmlSP), Groups: []string{"staff"}}
	c.UsernameAttribute = usernameAttribute
	op.clients = []ssoClient{c}
	idp, e := op.applicationIDP(issuer, c, public)
	if e != nil {
		t.Fatal(e)
	}
	xmlIDP, e := xml.Marshal(idp.Metadata())
	if e != nil {
		t.Fatal(e)
	}
	sp.IDPMetadata = idp.Metadata()
	start, reqID, e := samlRedirect(sp, "relay")
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", start, nil)
	upstream, e := saml.NewIdpAuthnRequest(idp, r)
	if e != nil {
		t.Fatal(e)
	}
	if e = upstream.Validate(); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	sess := &saml.Session{ID: "fixture", Index: "fixture", CreateTime: now, ExpireTime: now.Add(time.Hour), NameID: "domain-user", NameIDFormat: string(saml.PersistentNameIDFormat), CustomAttributes: []saml.Attribute{{Name: "halocta_sam", Values: []saml.AttributeValue{{Value: "alex"}}}, {Name: "halocta_sid", Values: []saml.AttributeValue{{Value: "S-1-5-21-42"}}}}}
	if e = (saml.DefaultAssertionMaker{}).MakeAssertion(upstream, sess); e != nil {
		t.Fatal(e)
	}
	form, e := upstream.PostBinding()
	if e != nil {
		t.Fatal(e)
	}
	sam, sid, e := op.samlIdentity(issuer, string(xmlIDP), reqID, form.SAMLResponse)
	if e != nil || sam != "alex" || sid != "S-1-5-21-42" {
		t.Fatal(sam, sid, e)
	}
	if _, _, e = op.samlIdentity(issuer, string(xmlIDP), "other-request", form.SAMLResponse); e == nil {
		t.Fatal("expected request binding")
	}
	path := filepath.Join(dir, "directory.json")
	if e = os.WriteFile(path, []byte(`{"users":[{"username":"member","groups":["staff"]},{"username":"outside"}]}`), 0600); e != nil {
		t.Fatal(e)
	}
	db, err := bolt.Open(filepath.Join(dir, "audit.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	p := &portal{db: db, sso: op, origin: "https://portal.example", directory: store.JSONFile{Path: path}}
	if firstNode != nil {
		p.state.pool = firstNode.pool
	}
	h := p.routes()
	run := func(target string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("GET", target, nil)
		if public && r.URL.Path == idp.SSOURL.Path {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			target, err := r.URL.Parse(w.Header().Get("Location"))
			if err != nil || w.Code != 307 || target.Host != r.Host || target.RawQuery != r.URL.RawQuery || target.Path != samlSessionPath+c.ID+"/sso" {
				t.Fatalf("binding redirect %d %v", w.Code, target)
			}
			r = httptest.NewRequest("GET", target.String(), nil)
		}
		for _, ck := range cookies {
			r.AddCookie(ck)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	login := func(user string) *http.Cookie {
		ck := cookie(token(), 900)
		v := session{person: person{user, "local", user}, Until: now.Add(15 * time.Minute)}
		if e := p.state.put(t.Context(), "session", digest(ck.Value), v, v.Until); e != nil {
			t.Fatal(e)
		}
		return ck
	}
	relay := "next"
	if public && usernameAttribute == "username" {
		relay = "/ng/system/administrator/?section=配置&search=one%2Btwo+three&view=users&sort=display-name&caption=\"测试\""
		longStart, _, err := samlRedirect(sp, relay)
		if err != nil {
			t.Fatal(err)
		}
		op.clients[0].AllowLongRelayPath = new(false)
		denied := run(longStart)
		if denied.Code != 400 || !strings.Contains(denied.Body.String(), "80 字节") || strings.Contains(denied.Body.String(), "administrator") {
			t.Fatal("expected a length-only error in strict mode")
		}
		op.clients[0].AllowLongRelayPath = nil
		tampered := strings.Replace(longStart, "administrator", "changed", 1)
		if tampered == longStart || run(tampered).Code != 400 {
			t.Fatal("accepted changed RelayState in signed Redirect binding")
		}
	}
	if public {
		request, err := sp.MakeAuthenticationRequest(idp.SSOURL.String(), saml.HTTPPostBinding, saml.HTTPPostBinding)
		if err != nil {
			t.Fatal(err)
		}
		match := regexp.MustCompile(`name="SAMLRequest" value="([^"]+)"`).FindSubmatch(request.Post("post-binding"))
		if len(match) != 2 {
			t.Fatal("missing POST request")
		}
		body := url.Values{"SAMLRequest": {html.UnescapeString(string(match[1]))}, "RelayState": {relay}}.Encode()
		post := func(target string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}
		redirect := post(idp.SSOURL.String())
		next, err := idp.SSOURL.Parse(redirect.Header().Get("Location"))
		if err != nil || next.Host != idp.SSOURL.Host || redirect.Code != http.StatusTemporaryRedirect {
			t.Fatalf("POST binding redirect: %d %v", redirect.Code, next)
		}
		if w := post(next.String()); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/sso/login?sso=") {
			t.Fatalf("POST binding login: %d %s", w.Code, w.Body.String())
		}
		body = url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(make([]byte, 65537))}}.Encode()
		if w := post(next.String()); w.Code != 400 || !strings.Contains(w.Body.String(), "65537") || strings.Contains(w.Body.String(), "RelayState") {
			t.Fatal("oversized XML must be reported separately")
		}
	}
	if w := run(start, login("outside")); w.Code != 403 {
		t.Fatalf("group denial %d", w.Code)
	}
	if w := run(start); w.Code != 400 {
		t.Fatal("application accepted a duplicate request")
	}
	start, reqID, e = samlRedirect(sp, relay)
	if e != nil {
		t.Fatal(e)
	}
	first := run(start)
	if first.Code != 303 {
		t.Fatal(first.Code, first.Body.String())
	}
	u, _ := url.Parse(first.Header().Get("Location"))
	if public && u.Path != "/sso/login" {
		t.Fatalf("unexpected login page %s", u.Path)
	}
	resume := "https://portal.example" + oidcPath + "/resume?flow=" + u.Query().Get("sso")
	if secondNode != nil {
		peer := &portal{db: db, sso: op, origin: p.origin, directory: p.directory, state: authState{pool: secondNode.pool}}
		h = peer.routes()
	}
	member := login("member")
	w := run(resume, first.Result().Cookies()[0], member)
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if run(resume, first.Result().Cookies()[0], login("member")).Code != 400 {
		t.Fatal("continuation reused")
	}
	back := regexp.MustCompile(`name="RelayState" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(back) != 2 || html.UnescapeString(back[1]) != relay || !strings.Contains(w.Body.String(), `action="`+sp.AcsURL.String()+`"`) {
		t.Fatal("login did not preserve the original RelayState and registered ACS")
	}
	encoded := regexp.MustCompile(`name="SAMLResponse" value="([^"]+)"`).FindStringSubmatch(w.Body.String())
	if len(encoded) != 2 {
		t.Fatal("application response missing")
	}
	val, e := base64.StdEncoding.DecodeString(html.UnescapeString(encoded[1]))
	if e != nil {
		t.Fatal(e)
	}
	a, e := sp.ParseXMLResponse(val, []string{reqID}, sp.AcsURL)
	if e != nil || a.Subject.NameID.Value != subject(person{"member", "local", "member"}) {
		t.Fatal("application assertion", e)
	}
	groupClaim := false
	userAttributes := map[string][]string{}
	for _, statement := range a.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if attribute.Name == "username" || attribute.Name == "LoginName" || attribute.Name == "urn:oid:0.9.2342.19200300.100.1.1" {
				for _, v := range attribute.Values {
					userAttributes[attribute.Name] = append(userAttributes[attribute.Name], v.Value)
				}
			}
			if attribute.Name == "urn:oid:1.3.6.1.4.1.5923.1.1.1.1" && len(attribute.Values) == 1 && attribute.Values[0].Value == "staff" {
				groupClaim = true
			}
		}
	}
	if uid := userAttributes["urn:oid:0.9.2342.19200300.100.1.1"]; len(uid) != 1 || uid[0] != "member" {
		t.Fatalf("invalid signed uid attribute: %v", uid)
	}
	for _, name := range []string{"username", "LoginName"} {
		values := userAttributes[name]
		if name == usernameAttribute {
			if len(values) != 1 || values[0] != "member" {
				t.Fatalf("invalid signed %s attribute: %v", name, values)
			}
		} else if len(values) != 0 {
			t.Fatalf("unexpected %s attribute: %v", name, values)
		}
	}
	if !groupClaim {
		t.Fatal("signed assertion missing the user group")
	}
	// Logout on the other node, without Halocta Auth cookies. A signed request
	// for this login must not terminate another session of the same account.
	h = p.routes()
	other := login("member")
	secondStart, _, err := samlRedirect(sp, "second-device")
	if err != nil {
		t.Fatal(err)
	}
	if w := run(secondStart, other); w.Code != 200 {
		t.Fatal("second device login failed", w.Code)
	}
	logout, err := sp.MakeLogoutRequest(idp.LogoutURL.String(), a.Subject.NameID.Value, saml.WithSessionIndex(a.AuthnStatements[0].SessionIndex))
	if err != nil {
		t.Fatal(err)
	}
	unsigned := run(logout.Redirect("relay").String())
	if unsigned.Code != 400 || !p.state.get(t.Context(), "session", digest(member.Value), &session{}) {
		t.Fatal("unsigned logout accepted")
	}
	target, err := sp.RedirectLogoutRequestURL(logout, "relay")
	if err != nil {
		t.Fatal(err)
	}
	reply := run(target.String())
	if reply.Code != 302 {
		t.Fatal(reply.Code, reply.Body.String())
	}
	redirect, err := url.Parse(reply.Header().Get("Location"))
	if err != nil || redirect.Host != sp.SloURL.Host || redirect.Query().Get("RelayState") != "relay" {
		t.Fatalf("logout redirect %v", redirect)
	}
	response, err := sp.ParseLogoutResponse(httptest.NewRequest("GET", redirect.String(), nil), []string{logout.ID})
	if err != nil || response.Status.StatusCode.Value != saml.StatusSuccess {
		t.Fatal("invalid signed logout response", err)
	}
	if p.state.get(t.Context(), "session", digest(member.Value), &session{}) || !p.state.get(t.Context(), "session", digest(other.Value), &session{}) {
		t.Fatal("incorrect session revocation")
	}
	if run(target.String()).Code != 400 {
		t.Fatal("accepted replayed logout")
	}

	// Exercise the POST response and the optional absence of SessionIndex.
	req, err := sp.MakeLogoutRequest(idp.LogoutURL.String(), a.Subject.NameID.Value)
	if err != nil {
		t.Fatal(err)
	}
	rendered := req.Post("post")
	match := regexp.MustCompile(`name="SAMLRequest" value="([^"]+)"`).FindSubmatch(rendered)
	if len(match) != 2 {
		t.Fatal("missing POST request")
	}
	fields := url.Values{"SAMLRequest": {html.UnescapeString(string(match[1]))}, "RelayState": {"post"}}
	post := httptest.NewRequest("POST", idp.LogoutURL.String(), strings.NewReader(fields.Encode()))
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	result := httptest.NewRecorder()
	h.ServeHTTP(result, post)
	match = regexp.MustCompile(`name="SAMLResponse" value="([^"]+)"`).FindSubmatch(result.Body.Bytes())
	if result.Code != 200 || len(match) != 2 {
		t.Fatal("missing POST response", result.Code, result.Body.String())
	}
	callback := httptest.NewRequest("POST", sp.SloURL.String(), strings.NewReader(url.Values{"SAMLResponse": {html.UnescapeString(string(match[1]))}}.Encode()))
	callback.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err = sp.ParseLogoutResponse(callback, []string{req.ID})
	if err != nil || response.Status.StatusCode.Value != saml.StatusSuccess {
		t.Fatal("invalid POST logout response", err)
	}
	if p.state.get(t.Context(), "session", digest(other.Value), &session{}) {
		t.Fatal("indexless logout did not revoke the second device login")
	}
	if _, ok := op.client(r.Context(), "desk"); ok {
		t.Fatal("SAML app accepted as OIDC")
	}
}

func TestSAMLUsernameMapping(t *testing.T) {
	for _, name := range []string{"username", "LoginName", "urn:example:accounts:id", "urn:oid:0.9.2342.19200300.100.1.1"} {
		t.Run(name, func(t *testing.T) {
			a := saml.Assertion{AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{{Name: "groups"}, {Name: name, NameFormat: "urn:example:format"}, {Name: name, NameFormat: "urn:example:format"}}}}}
			setSAMLUsername(&a, name, "alice")
			attrs := a.AttributeStatements[0].Attributes
			if len(attrs) != 2 || attrs[0].Name != "groups" || attrs[1].Name != name || attrs[1].NameFormat != "urn:example:format" || len(attrs[1].Values) != 1 || attrs[1].Values[0].Value != "alice" {
				t.Fatalf("unexpected attributes: %#v", attrs)
			}
		})
	}
}
