package sidecar

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"halocta/internal/model"
	"halocta/internal/portalingress"
)

const unifiedTestOrigin = "https://guest.example.test"

type sharedPortalLab struct {
	t     *testing.T
	entry http.Handler
	sites map[string]*Portal
}

func newSharedPortalLab(t *testing.T, upstream func(*Portal, http.Handler) http.Handler) sharedPortalLab {
	t.Helper()
	lab := sharedPortalLab{t: t, sites: map[string]*Portal{}}
	cfg := portalingress.Config{Origin: unifiedTestOrigin}
	for _, id := range []string{"global", "home2"} {
		p := gatewayLab(t).p
		p.cfg.Origin, p.cfg.IngressSite = unifiedTestOrigin, id
		p.cfg.Gateways[0].ID, p.cfg.Gateways[0].Key = id, gatewayKey(id)
		p.cfg.ApprovalKey = approvalKey(id)
		p.cfg.Approvers = []string{"wecom:corp:employee", "entra:" + p.cfg.TeamsTenant + ":" + testPortalObject}
		if err := p.configureGateways(); err != nil {
			t.Fatal(err)
		}
		lab.sites[id] = p
		handler := p.handler()
		if upstream != nil {
			handler = upstream(p, handler)
		}
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		cfg.Sites = append(cfg.Sites, portalingress.Site{ID: id, Upstream: server.URL, Gateways: []string{id}})
	}
	var err error
	lab.entry, err = portalingress.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return lab
}

func gatewayKey(site string) string  { return "test-gateway-key-unified-sites-" + site }
func approvalKey(site string) string { return "test-approval-key-unified-sites-" + site }
func gatewayPath(site string) string { return "/portal/api/gateways/" + site }

func (l sharedPortalLab) request(method, path, key, body string, status int, cookies ...*http.Cookie) *http.Response {
	l.t.Helper()
	r := httptest.NewRequest(method, unifiedTestOrigin+path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	} else if method == http.MethodPost {
		r.Header.Set("Origin", unifiedTestOrigin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	r.Header.Set(model.PortalIngressSiteHeader, "caller-supplied")
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	l.entry.ServeHTTP(w, r)
	if w.Code != status {
		l.t.Fatalf("%s %s returned %d, want %d: %s", method, path, w.Code, status, w.Body.String())
	}
	result := w.Result()
	l.t.Cleanup(func() { result.Body.Close() })
	return result
}

const guestRequest = `{"ip":"198.51.100.10","mac":"02:01:02:03:04:05"}`

func (l sharedPortalLab) start(site string) string {
	l.t.Helper()
	response := l.request("POST", gatewayPath(site)+"/sessions", gatewayKey(site), guestRequest, 200)
	var result struct {
		Login string `json:"login_url"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		l.t.Fatal(err)
	}
	prefix := unifiedTestOrigin + "/portal/" + site + "."
	if !strings.HasPrefix(result.Login, prefix) {
		l.t.Fatalf("site %s returned incorrect login URL %q", site, result.Login)
	}
	return strings.TrimPrefix(result.Login, unifiedTestOrigin)
}

func (l sharedPortalLab) confirmAccess(site, path string) {
	l.t.Helper()
	token := strings.TrimPrefix(path, "/portal/")
	response := l.request("GET", gatewayPath(site)+"/grants", gatewayKey(site), "", 200)
	var result struct {
		Grants []portalGatewayGrant
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		l.t.Fatal(err)
	}
	if len(result.Grants) != 1 || result.Grants[0].ID != token || result.Grants[0].Applied {
		l.t.Fatalf("unexpected grants for %s: %+v", site, result.Grants)
	}
	l.request("PUT", gatewayPath(site)+"/grants/"+token, gatewayKey(site), "", 204)
	session, ok := l.sites[site].lookup(token)
	if !ok || session.state != "granted" {
		l.t.Fatal("network grant was not confirmed by its gateway")
	}
}

func TestUnifiedPortalRoutesSiteLoginAndPrivateApproval(t *testing.T) {
	l := newSharedPortalLab(t, nil)
	l.request("POST", gatewayPath("global")+"/sessions", gatewayKey("home2"), guestRequest, 401)
	l.request("POST", gatewayPath("unknown")+"/sessions", gatewayKey("global"), guestRequest, 403)
	global, home := l.start("global"), l.start("home2")
	l.request("GET", "/portal/teams", "", "", 200)
	l.request("GET", "/portal/teams-scan.js", "", "", 200)
	l.request("GET", home+"/qr", "", "", 200)
	l.request("POST", global, "", "method=password&username=bob&password=correct", 303)
	l.request("POST", home, "", "method=request-approval", 303)
	l.request("GET", "/portal/api/approvals", approvalKey("home2"), "", 400)
	l.request("GET", "/portal/api/approvals?site=home2", approvalKey("global"), "", 401)
	list := l.request("GET", "/portal/api/approvals?site=home2", approvalKey("home2"), "", 200)
	var pending struct{ Requests []struct{ ID string } }
	if err := json.NewDecoder(list.Body).Decode(&pending); err != nil {
		t.Fatal(err)
	}
	if len(pending.Requests) != 1 || !strings.HasPrefix(pending.Requests[0].ID, "home2.") {
		t.Fatalf("incorrect approval requests: %+v", pending)
	}
	decisionPath := "/portal/api/approvals/" + pending.Requests[0].ID
	const approve = `{"decision":"approve","approver":"sponsor"}`
	l.request("PUT", decisionPath, approvalKey("global"), approve, 401)
	l.request("PUT", decisionPath, approvalKey("home2"), approve, 204)
	l.request("PUT", gatewayPath("global")+"/grants/"+strings.TrimPrefix(home, "/portal/"), gatewayKey("global"), "", 409)
	l.confirmAccess("global", global)
	l.confirmAccess("home2", home)
}

const testPortalObject = "00000000-0000-4000-8000-000000000002"

func TestUnifiedPortalRoutesBothEnterpriseCallbacks(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	l := newSharedPortalLab(t, func(p *Portal, handler http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/portal/callback" && p.cfg.IngressSite == "global" {
				p.mu.Lock()
				flow := p.flows[r.URL.Query().Get("state")]
				p.mu.Unlock()
				client := &http.Client{Transport: testUnifiedEntra(p.cfg, flow, key)}
				r = r.WithContext(context.WithValue(r.Context(), oauth2.HTTPClient, client))
			}
			handler.ServeHTTP(w, r)
		})
	})
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = portalTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "qyapi.weixin.qq.com" {
			switch r.URL.Path {
			case "/cgi-bin/gettoken":
				return portalJSON(map[string]string{"access_token": "app-token"}), nil
			case "/cgi-bin/auth/getuserinfo":
				return portalJSON(map[string]string{"userid": "employee"}), nil
			}
		}
		return nil, fmt.Errorf("unexpected identity endpoint")
	})

	type callback struct {
		site, path, scan, returnPath string
		cookie                       *http.Cookie
	}
	flows := []callback{}
	for _, auth := range []struct{ site, method string }{{"global", "teams"}, {"home2", "wecom"}} {
		path := l.start(auth.site)
		session, ok := l.sites[auth.site].lookup(strings.TrimPrefix(path, "/portal/"))
		if !ok {
			t.Fatal("could not read the visitor session")
		}
		scanPath := "/portal/" + session.scan
		response := l.request("POST", scanPath, "", "method="+auth.method, 303)
		redirect, err := response.Location()
		if err != nil {
			t.Fatal(err)
		}
		query := redirect.Query()
		state, ok := model.PortalTicketSite(query.Get("state"))
		cookies := response.Cookies()
		if !ok || state != auth.site || query.Get("redirect_uri") != unifiedTestOrigin+"/portal/callback" ||
			len(cookies) != 1 || cookies[0].Name != model.PortalCookieName(auth.site) {
			t.Fatalf("incorrect OAuth routing for %s", auth.site)
		}
		callbackPath := "/portal/callback?code=test-code&state=" + url.QueryEscape(query.Get("state"))
		flows = append(flows, callback{site: auth.site, path: path, scan: scanPath, returnPath: callbackPath, cookie: cookies[0]})
	}
	l.request("GET", flows[1].returnPath, "", "", 403, flows[0].cookie)
	for _, flow := range flows {
		l.request("GET", flow.returnPath, "", "", 200, flows[0].cookie, flows[1].cookie)
		p := l.sites[flow.site]
		p.mu.Lock()
		var confirmation string
		for id, entry := range p.flows {
			if entry.actor != "" && "/portal/"+entry.token == flow.scan {
				confirmation = id
			}
		}
		p.mu.Unlock()
		if confirmation == "" {
			t.Fatal("the callback did not authenticate on the issuing site")
		}
		l.request("POST", flow.scan, "", "method=confirm&confirmation="+url.QueryEscape(confirmation), 303, flow.cookie)
		l.confirmAccess(flow.site, flow.path)
	}
}

func testUnifiedEntra(cfg PortalConfig, flow portalFlow, key *rsa.PrivateKey) portalTransport {
	issuer := "https://login.microsoftonline.com/" + cfg.TeamsTenant + "/v2.0"
	enc := base64.RawURLEncoding.EncodeToString
	return func(r *http.Request) (*http.Response, error) {
		switch r.URL.String() {
		case cfg.msOAuth().Endpoint.TokenURL:
			if r.FormValue("code_verifier") != flow.verifier {
				return nil, fmt.Errorf("incorrect code verifier")
			}
			claims, _ := json.Marshal(map[string]any{"iss": issuer, "aud": cfg.TeamsClient,
				"sub": "employee", "oid": testPortalObject, "tid": cfg.TeamsTenant,
				"nonce": flow.nonce, "exp": time.Now().Add(time.Minute).Unix()})
			unsigned := enc([]byte(`{"alg":"RS256","kid":"unified"}`)) + "." + enc(claims)
			digest := sha256.Sum256([]byte(unsigned))
			signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				return nil, err
			}
			return portalJSON(map[string]string{"id_token": unsigned + "." + enc(signature), "access_token": "unused", "token_type": "Bearer"}), nil
		case issuer + "/.well-known/openid-configuration":
			return portalJSON(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/keys"}), nil
		case issuer + "/keys":
			return portalJSON(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "unified",
				"alg": "RS256", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}}), nil
		default:
			return nil, fmt.Errorf("unexpected Entra endpoint")
		}
	}
}
