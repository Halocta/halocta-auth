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
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
	"halocta/internal/model"
)

// The fixture issues an RS256 token independently of the OIDC verifier and
// supplies provider responses through HTTP, including discovery and key lookup.
type portalTransport func(*http.Request) (*http.Response, error)

func (tr portalTransport) RoundTrip(r *http.Request) (*http.Response, error) { return tr(r) }
func portalJSON(v any) *http.Response {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(string(raw)))}
}

func TestPortalEntraIdentity(t *testing.T) {
	p := newPortalLab(t).p
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issuer := "https://login.microsoftonline.com/" + p.cfg.TeamsTenant + "/v2.0"
	enc := base64.RawURLEncoding.EncodeToString
	f := portalFlow{method: "teams", origin: "https://team-login.example.test:9443", nonce: "original", verifier: oauth2.GenerateVerifier()}
	for _, tc := range []string{"valid", "wrong tenant", "wrong nonce", "wrong signature", "wrong audience"} {
		t.Run(tc, func(t *testing.T) {
			claims := map[string]any{"iss": issuer, "aud": "client", "sub": "subject", "oid": "00000000-0000-4000-8000-000000000002", "tid": p.cfg.TeamsTenant, "nonce": f.nonce, "exp": time.Now().Add(time.Minute).Unix()}
			switch tc {
			case "wrong tenant":
				claims["tid"] = "00000000-0000-4000-8000-000000000003"
			case "wrong nonce":
				claims["nonce"] = "other"
			case "wrong audience":
				claims["aud"] = "other"
			}
			payload, _ := json.Marshal(claims)
			unsigned := enc([]byte(`{"alg":"RS256","kid":"test"}`)) + "." + enc(payload)
			digest := sha256.Sum256([]byte(unsigned))
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			if tc == "wrong signature" {
				sig[0] ^= 1
			}
			client := &http.Client{Transport: portalTransport(func(r *http.Request) (*http.Response, error) {
				switch r.URL.String() {
				case p.cfg.msOAuth().Endpoint.TokenURL:
					if r.Method != "POST" || r.FormValue("code_verifier") != f.verifier || r.FormValue("code") != "test-code" ||
						r.FormValue("redirect_uri") != f.origin+"/portal/callback" {
						return nil, fmt.Errorf("invalid code exchange")
					}
					return portalJSON(map[string]string{"id_token": unsigned + "." + enc(sig), "access_token": "unused", "token_type": "Bearer"}), nil
				case issuer + "/.well-known/openid-configuration":
					return portalJSON(map[string]string{"issuer": issuer, "jwks_uri": issuer + "/keys"}), nil
				case issuer + "/keys":
					return portalJSON(map[string]any{"keys": []any{map[string]string{"kty": "RSA", "kid": "test", "alg": "RS256", "n": enc(key.N.Bytes()), "e": enc(big.NewInt(int64(key.E)).Bytes())}}}), nil
				default:
					return nil, fmt.Errorf("unexpected endpoint %s", r.URL.Path)
				}
			})}
			ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
			sub, err := p.externalIdentity(ctx, portalApplications{PortalConfig: p.cfg}, f, "test-code")
			if (err == nil) != (tc == "valid") {
				t.Fatalf("subject %q, err %v", sub, err)
			}
			if tc == "valid" && sub != "entra:"+p.cfg.TeamsTenant+":"+claims["oid"].(string) {
				t.Fatal(sub)
			}
		})
	}
}

func TestPortalWeComConfirmation(t *testing.T) {
	l := newPortalLab(t)
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	http.DefaultTransport = portalTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "qyapi.weixin.qq.com" {
			return nil, fmt.Errorf("wrong host")
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case "/cgi-bin/gettoken":
			if q.Get("corpid") != "corp" || q.Get("corpsecret") != "test" {
				return nil, fmt.Errorf("invalid app")
			}
			return portalJSON(map[string]string{"access_token": "app-token"}), nil
		case "/cgi-bin/auth/getuserinfo":
			if q.Get("access_token") != "app-token" {
				return nil, fmt.Errorf("missing app token")
			}
			if q.Get("code") == "external" {
				return portalJSON(map[string]string{"openid": "nonmember"}), nil
			}
			return portalJSON(map[string]string{"userid": "member-1"}), nil
		default:
			return nil, fmt.Errorf("unexpected endpoint")
		}
	})
	for _, code := range []string{"external", "member"} {
		start := l.form(l.token, l.p.cfg.Origin, url.Values{"method": {"wecom"}})
		dest, _ := start.Result().Location()
		r := httptest.NewRequest("GET", "/portal/callback?state="+dest.Query().Get("state")+"&code="+code, nil)
		cookie := start.Result().Cookies()[0]
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		l.p.handler().ServeHTTP(w, r)
		if code == "external" {
			if w.Code != 403 {
				t.Fatal("accepted unidentified external user")
			}
			continue
		}
		if w.Code != 200 || !strings.Contains(w.Body.String(), "wecom:corp:member-1") || l.commands != 0 {
			t.Fatal("confirmation required")
		}
		replay := httptest.NewRecorder()
		l.p.handler().ServeHTTP(replay, r)
		if replay.Code != 403 {
			t.Fatal("callback replay")
		}
		var id string
		for k, f := range l.p.flows {
			if f.actor != "" {
				id = k
			}
		}
		v := url.Values{"method": {"confirm"}, "confirmation": {id}}
		l.form(l.token, l.p.cfg.Origin, v)
		if l.commands != 0 {
			t.Fatal("unbound confirmation")
		}
		req := httptest.NewRequest("POST", "/portal/"+l.token, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", l.p.cfg.Origin)
		req.AddCookie(cookie)
		res := httptest.NewRecorder()
		l.p.handler().ServeHTTP(res, req)
		if res.Code != 303 || l.commands != 1 {
			t.Fatalf("confirmation %d", res.Code)
		}
	}
}

func TestSiteApplicationSettingsReplaceLocalOAuthIDs(t *testing.T) {
	l := newPortalLab(t)
	l.cfg.Site = &model.SiteSettings{PortalApps: map[string]model.PortalApp{
		"wecom": {Organization: "wwSite", ClientID: "100002", Secret: "site-secret"},
		"teams": {Organization: "00000000-0000-4000-8000-000000000003", ClientID: "00000000-0000-4000-8000-000000000004", Secret: "tenant-secret"},
	}}
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := l.p.providerConfig(l.p.deps.Snap.Get().Site, "")
	if c.WeComSecret != "site-secret" || c.TeamsSecret != "tenant-secret" {
		t.Fatal("site snapshot not applied")
	}
	code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	if code != 200 {
		t.Fatal(code, attrs)
	}
	token := strings.TrimPrefix(attrs["Cisco-AVPair"].(restReplyValues).Values[1], "url-redirect="+c.Origin+"/portal/")
	for _, method := range []string{"wecom", "teams"} {
		rec := l.form(token, c.Origin, url.Values{"method": {method}})
		loc, err := rec.Result().Location()
		if err != nil {
			t.Fatal(err)
		}
		if method == "wecom" && (loc.Query().Get("appid") != "wwSite" || loc.Query().Get("agentid") != "100002") {
			t.Fatal("wrong WeCom app")
		}
		if method == "teams" && (loc.Query().Get("client_id") != c.TeamsClient || !strings.Contains(loc.Path, c.TeamsTenant)) {
			t.Fatal("wrong Entra application")
		}
	}
}
