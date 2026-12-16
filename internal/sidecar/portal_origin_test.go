package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/skip2/go-qrcode"
	"halocta/internal/model"
	"halocta/internal/portalingress"
)

type portalOriginClient struct {
	t       *testing.T
	handler http.Handler
}

func (c portalOriginClient) request(method, target, origin, body string, status int, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	c.t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("X-Forwarded-Host", "office.example.test:8443")
	if strings.HasPrefix(r.URL.Path, "/portal/api/") {
		r.Header.Set("Authorization", "Bearer "+portalTestGatewayKey)
	} else if method == "POST" {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	c.handler.ServeHTTP(w, r)
	if w.Code != status {
		c.t.Fatalf("%s %s returned %d, want %d: %.200s", method, target, w.Code, status, w.Body.String())
	}
	return w
}

func TestPortalOriginCWAAndOAuth(t *testing.T) {
	const office = "https://office.example.test:8443"
	l := newPortalLab(t)
	shared := l.p.cfg.Origin
	l.cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Office", PortalPath: "office", PortalDevices: []string{"switch"},
		PortalOrigin: office, Password: true, Teams: true, WeCom: true, GuestGroup: "guests",
	}}
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	if code != 200 {
		t.Fatal(code, attrs)
	}
	redirect := attrs["Cisco-AVPair"].(restReplyValues).Values[1]
	token, ok := strings.CutPrefix(redirect, "url-redirect="+office+"/portal/office?ticket=")
	if !ok || token == "" {
		t.Fatal(redirect)
	}
	path := "/portal/" + token
	named := "/portal/office?ticket=" + token
	c := portalOriginClient{t, l.p.handler()}
	c.request("GET", office+named, "", "", 200)
	c.request("GET", shared+named, "", "", 404)
	c.request("GET", shared+path, "", "", 410)
	c.request("GET", "https://office.example.test"+path, "", "", 421)
	c.request("GET", "https://unknown.test"+path, "", "", 421)
	c.request("GET", office+"/portal/default", "", "", 404)
	c.request("GET", office+"/portal/api/gateways/branch/grants", "", "", 421)
	if target := c.request("GET", office+path, "", "", 302).Header().Get("Location"); target != named {
		t.Fatal(target)
	}
	for _, origin := range []string{"", shared, "https://office.example.test", office + "/"} {
		c.request("POST", office+path, origin, "method=teams", 403)
	}
	c.request("POST", shared+path, shared, "method=teams", 410)
	for _, method := range []string{"teams", "wecom"} {
		w := c.request("POST", office+path, office, "method="+method, 303)
		redirect, err := url.Parse(w.Header().Get("Location"))
		if err != nil || redirect.Query().Get("redirect_uri") != office+"/portal/callback" {
			t.Fatal(method, redirect, err)
		}
		state := redirect.Query().Get("state")
		cookie := w.Result().Cookies()[0]
		callback := "/portal/callback?state=" + state + "&error=denied"
		c.request("GET", shared+callback, "", "", 403, cookie)
		if _, ok := l.p.flows[state]; !ok {
			t.Fatal("wrong origin consumed OAuth state")
		}
		c.request("GET", office+callback, "", "", 403, cookie)
		if _, ok := l.p.flows[state]; ok {
			t.Fatal("valid cancellation did not consume OAuth state")
		}
	}
	const moved = "https://new.example.test"
	l.cfg.Portal.Portals[0].PortalOrigin = moved
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c.request("GET", office+path, "", "", 421)
	c.request("GET", moved+path, "", "", 410)
	if _, ok := l.p.lookup(token); ok {
		t.Fatal("portal origin change retained a stale session")
	}
}

func TestPortalOriginGatewayAndApprovals(t *testing.T) {
	const reception = "https://guests.example.test"
	l := gatewayLab(t)
	shared := l.p.cfg.Origin
	l.cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Reception", PortalPath: "reception", SourceNetworks: []string{"198.51.100.0/25"},
		PortalOrigin: reception, GuestRegistration: "approval", SponsorGroup: "staff", GuestGroup: "guests",
	}}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	l.p.cfg.IngressSite = "edge"
	server := httptest.NewServer(l.p.handler())
	t.Cleanup(server.Close)
	entry, err := portalingress.New(portalingress.Config{
		Origin: shared, PortalOrigins: []string{reception},
		Sites: []portalingress.Site{{ID: "edge", Upstream: server.URL, Gateways: []string{"branch"}}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := portalOriginClient{t, entry}
	start := func(origin, body string) string {
		t.Helper()
		w := c.request("POST", shared+"/portal/api/gateways/branch/sessions", "", body, 200)
		var result struct {
			Login string `json:"login_url"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || !strings.HasPrefix(result.Login, origin+"/portal/edge.") {
			t.Fatal(result.Login, err)
		}
		return strings.TrimPrefix(result.Login, origin)
	}
	path := start(reception, guestRequest)
	other := start(shared, strings.Replace(guestRequest, ".10\"", ".180\"", 1))
	c.request("GET", reception+other, "", "", 410)
	c.request("GET", shared+path, "", "", 410)
	c.request("POST", reception+":443"+path, reception, "method=request-sponsor&applicant=Visitor", 303)
	s, ok := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
	if !ok {
		t.Fatal("lost visitor ticket")
	}
	c.request("GET", shared+path+"/approval", "", "", 410)
	c.request("GET", shared+path+"/qr", "", "", 404)
	c.request("GET", shared+"/portal/"+s.scan, "", "", 410)
	c.request("GET", reception+"/portal/"+s.scan, "", "", 200)
	png, err := qrcode.Encode(reception+"/portal/"+s.scan, qrcode.Medium, 224)
	if err != nil || !bytes.Equal(c.request("GET", reception+path+"/qr", "", "", 200).Body.Bytes(), png) {
		t.Fatal("approval QR must point at the selected portal")
	}
	const inbox = "/portal/sponsors?site=edge"
	const login = "action=login&username=alice&password=correct"
	approve := "action=approve&request=" + s.scan
	staff := c.request("POST", shared+inbox, shared, login, 303).Result().Cookies()[0]
	for _, origin := range []string{shared, reception} {
		if strings.Contains(c.request("GET", origin+inbox, "", "", 200, staff).Body.String(), s.scan) {
			t.Fatal("shared reviewer cookie exposed a different portal")
		}
	}
	c.request("POST", shared+inbox, shared, approve, 200, staff)
	if current, _ := l.p.lookup(s.token); current.state != "pending" {
		t.Fatal("shared reviewer approved a different portal")
	}
	reviewer := c.request("POST", reception+inbox, reception, login, 303).Result().Cookies()[0]
	if !strings.Contains(c.request("GET", reception+inbox, "", "", 200, reviewer).Body.String(), s.scan) {
		t.Fatal("dedicated reviewer did not see pending guest")
	}
	c.request("POST", reception+inbox, reception, approve, 200, reviewer)
	if current, _ := l.p.lookup(s.token); current.state != "reauth" {
		t.Fatal("dedicated reviewer did not approve guest")
	}

	// An ingress can know domains that are not configured on this site.
	l.cfg.Portal.Portals = nil
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	path = start(shared, guestRequest)
	c.request("GET", shared+path, "", "", 200)
	c.request("GET", reception+path, "", "", 421)
	c.request("POST", reception+path, shared, "method=request-sponsor&applicant=Visitor", 421)
	if l.p.originForHost("10.1.2.3:8843") != shared || l.p.originForHost("127.0.0.1:8999") != shared {
		t.Fatal("legacy ingress backend address not recognized")
	}
}
