package sidecar

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/snapshot"
)

type portalLab struct {
	p           *Portal
	cfg         model.Config
	request     authRequest
	token, scan string
	commands    int
}

func newPortalLab(t *testing.T) *portalLab {
	t.Helper()
	pw, err := identity.HashWith(fastParams, "correct")
	if err != nil {
		t.Fatal(err)
	}
	dev := model.Device{Name: "switch", IP: "192.0.2.1", Groups: []string{"edge"}, Vendor: "cisco", RadiusSecret: "secret"}
	cfg := model.Config{Portal: &model.PortalSettings{Enabled: true, DeviceGroup: "edge", RedirectACL: "REDIRECT", PreauthACL: "WEB", Password: true, Teams: true, WeCom: true, SponsorGroup: "staff", GuestGroup: "guests", EmailDomains: []string{"example.org"}}, Devices: []model.Device{dev},
		Users: []model.User{{Username: "alice", Hash: pw, Groups: []string{"staff"}}, {Username: "bob", Hash: pw, Groups: []string{"guests"}}}}
	for i, g := range []string{"staff", "guests"} {
		cfg.Policies = append(cfg.Policies, model.Policy{Name: g, Enabled: true, Allow: true, Priority: i + 1, Match: model.Match{UserGroups: []string{g}, Protocol: "radius"}, Outputs: model.Outputs{Radius: &model.RadiusAttrs{FilterID: g, SessionTimeout: "90"}}})
	}
	m := &snapshot.Manager{}
	if err := m.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	p, err := NewPortal(PortalConfig{Origin: "https://portal.test", Listen: "127.0.0.1:8999", SMTPHost: "mail.test", SMTPFrom: "test@example.org", WeComCorp: "corp", WeComAgent: "1", WeComSecret: "test", TeamsTenant: "00000000-0000-4000-8000-000000000001", TeamsClient: "client", TeamsSecret: "test"}, Deps{Snap: m})
	if err != nil {
		t.Fatal(err)
	}
	r := authRequest{NASIP: dev.IP, SenderIP: dev.IP, Service: "Call-Check", Username: "0011.2233.4455", endpointAVPs: endpointAVPs{StationHex: hex.EncodeToString([]byte("00-11-22-33-44-55"))}, AuditID: "ABC123", NASPort: "4"}
	code, attrs := p.radius(context.Background(), r, dev)
	if code != 200 || attrs["Filter-Id"] != "WEB" {
		t.Fatalf("first Access-Accept %d %v", code, attrs)
	}
	l := &portalLab{p: p, cfg: cfg, request: r}
	for _, s := range p.sessions {
		l.token, l.scan = s.token, s.scan
	}
	p.reauth = func(nas, secret, session, station, audit string) error {
		if nas != dev.IP || secret != dev.RadiusSecret || session != "" || station != "00-11-22-33-44-55" || audit != "ABC123" {
			t.Fatalf("incorrect CoA binding")
		}
		l.commands++
		return nil
	}
	return l
}

func (l *portalLab) form(token, origin string, values url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/portal/"+token, strings.NewReader(values.Encode()))
	r.Header.Set("Origin", origin)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	l.p.handler().ServeHTTP(w, r)
	return w
}

func TestPortalEmployeeAndGuestGrants(t *testing.T) {
	for _, tc := range []struct {
		method, user, filter string
		scan                 bool
	}{
		{"password", "alice", "staff", false}, {"sponsor", "alice", "guests", true}, {"sponsor", "bob", "", true}, {"sponsor", "alice", "", false}, {"password", "alice", "", true},
	} {
		t.Run(tc.method+tc.user+tc.filter, func(t *testing.T) {
			l := newPortalLab(t)
			token := l.token
			if tc.scan {
				token = l.scan
			}
			v := url.Values{"method": {tc.method}, "username": {tc.user}, "password": {"correct"}}
			if l.form(token, "https://unrelated.test", v).Code != 403 {
				t.Fatal("accepted wrong Origin")
			}
			w := l.form(token, l.p.cfg.Origin, v)
			if tc.filter == "" {
				if l.commands != 0 || w.Code == 303 {
					t.Fatal("unauthorized approval")
				}
				return
			}
			if l.commands != 1 || w.Code != 303 {
				t.Fatalf("approval: %d %s", w.Code, w.Body.String())
			}
			s, _ := l.p.lookup(token)
			if s.state != "reauth" {
				t.Fatal(s.state)
			}
			l.request.SessionHex = hex.EncodeToString([]byte("later"))
			code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
			if code != 200 || attrs["Filter-Id"] != tc.filter || attrs["Session-Timeout"] != "90" {
				t.Fatal(code, attrs)
			}
			l.p.stop("192.0.2.2", "later", "ABC123")
			if s, ok := l.p.lookup(token); !ok || s.state != "granted" {
				t.Fatal("wrong NAS revoked session")
			}
			l.p.stop(l.request.SenderIP, "later", "")
			if _, ok := l.p.lookup(token); ok {
				t.Fatal("accounting Stop failed to revoke")
			}
		})
	}
}

func TestPortalCWANewAuditIDRequiresApproval(t *testing.T) {
	l := newPortalLab(t)
	approve := url.Values{"method": {"sponsor"}, "decision": {"approve"}, "username": {"alice"}, "password": {"correct"}}
	if w := l.form(l.scan, l.p.cfg.Origin, approve); w.Code != http.StatusSeeOther || l.commands != 1 {
		t.Fatalf("expected guest approval to trigger CoA, got %d (%d commands)", w.Code, l.commands)
	}
	code, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	if code != 200 || attrs["Filter-Id"] != "guests" {
		t.Fatalf("original session was not granted: %d %v", code, attrs)
	}

	// Without a separate device grant, a live approval belongs to one audit ID.
	reconnect := l.request
	reconnect.AuditID = "DEF456"
	code, attrs = l.p.radius(context.Background(), reconnect, l.cfg.Devices[0])
	pair, ok := attrs["Cisco-AVPair"].(restReplyValues)
	if code != 200 || attrs["Filter-Id"] != "WEB" || !ok || len(pair.Values) != 2 {
		t.Fatalf("same MAC with a new audit ID must receive a restricted redirect: %d %v", code, attrs)
	}
	ticket, redirected := strings.CutPrefix(pair.Values[1], "url-redirect="+l.p.cfg.Origin+"/portal/")
	s, found := l.p.lookup(ticket)
	if !redirected || ticket == l.token || !found || s.state != "pending" || s.key.audit != reconnect.AuditID {
		t.Fatal("new CWA session did not receive its own pending ticket")
	}
}

func TestPortalEmailAndCoAFailure(t *testing.T) {
	l := newPortalLab(t)
	var delivered string
	l.p.sendCode = func(to, code string) error {
		if to != "test@example.org" {
			t.Fatal(to)
		}
		delivered = code
		return nil
	}
	post := func(method, email, code string) *httptest.ResponseRecorder {
		return l.form(l.token, l.p.cfg.Origin, url.Values{"method": {method}, "email": {email}, "code": {code}})
	}
	post("send-email", "test@sub.example.org", "")
	if delivered != "" {
		t.Fatal("sent to unlisted domain")
	}
	sent := post("send-email", "test@example.org", "")
	if !(strings.Contains(sent.Body.String(), `value="test@example.org"`) && strings.Contains(sent.Body.String(), `name="code"`)) {
		t.Fatal("verification form did not retain the requested address")
	}
	if len(delivered) != 8 {
		t.Fatal("missing 8 digit code")
	}
	post("email", "other@example.org", delivered)
	if l.commands != 0 {
		t.Fatal("code transferable")
	}
	if post("email", "test@example.org", delivered).Code != 303 || l.commands != 1 {
		t.Fatal("valid code rejected")
	}
	_, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	if attrs["Filter-Id"] != "guests" {
		t.Fatal(attrs)
	}
	l = newPortalLab(t)
	l.p.reauth = func(string, string, string, string, string) error { return errors.New("NAK") }
	l.form(l.token, l.p.cfg.Origin, url.Values{"method": {"password"}, "username": {"alice"}, "password": {"correct"}})
	s, _ := l.p.lookup(l.token)
	if s.state != "pending" {
		t.Fatal("NAK left a grant")
	}
	l.cfg.Portal.SponsorGroup = "changed-approvers"
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.p.lookup(l.scan); ok {
		t.Fatal("approval survived config change")
	}
}

func TestPortalBrowserFormOrigin(t *testing.T) {
	l := newPortalLab(t)
	r := httptest.NewRequest("GET", "/portal/"+l.token, nil)
	w := httptest.NewRecorder()
	l.p.handler().ServeHTTP(w, r)
	// Chromium sends Origin: null on form POST if the page uses no-referrer.
	if got := w.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("form origin policy: %s", got)
	}
}

func TestPortalOAuthBrowserBinding(t *testing.T) {
	l := newPortalLab(t)
	for _, method := range []string{"wecom", "teams"} {
		w := l.form(l.token, l.p.cfg.Origin, url.Values{"method": {method}})
		location, err := url.Parse(w.Header().Get("Location"))
		if err != nil || w.Code != 303 {
			t.Fatalf("provider redirect: %v %d", err, w.Code)
		}
		q := location.Query()
		if q.Get("state") == "" || q.Get("redirect_uri") != l.p.cfg.Origin+"/portal/callback" {
			t.Fatal(location)
		}
		if method == "teams" && (q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256") {
			t.Fatal("missing OIDC binding")
		}
		for _, suffix := range []string{"", "tampered"} {
			r := httptest.NewRequest("GET", "/portal/callback?code=invalid&state="+q.Get("state")+suffix, nil)
			rec := httptest.NewRecorder()
			l.p.handler().ServeHTTP(rec, r)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("unbound callback approved: %d", rec.Code)
			}
		}
	}
	if l.commands != 0 {
		t.Fatal("OAuth start/callback issued CoA without confirmation")
	}
}

func TestPortalRejectsUnboundRequests(t *testing.T) {
	l := newPortalLab(t)
	for name, change := range map[string]func(*authRequest){
		"wrong NAS":    func(r *authRequest) { r.NASIP = "192.0.2.77" },
		"no session":   func(r *authRequest) { r.SessionHex, r.AuditID = "", "" },
		"other MAC":    func(r *authRequest) { r.StationHex = hex.EncodeToString([]byte("00:01:02:03:04:05")) },
		"ordinary PAP": func(r *authRequest) { r.Service = "Login-User" },
	} {
		t.Run(name, func(t *testing.T) {
			r := l.request
			change(&r)
			if code, _ := l.p.radius(context.Background(), r, l.cfg.Devices[0]); code != 403 {
				t.Fatalf("unexpected RADIUS decision %d", code)
			}
		})
	}
	if len(l.p.sessions) != 1 {
		t.Fatal("rejected requests allocated sessions")
	}
}

func TestPortalCoAUsesInheritedRadiusSecret(t *testing.T) {
	l := newPortalLab(t)
	l.cfg.Devices[0].RadiusSecret = ""
	l.cfg.Devices = append(l.cfg.Devices, model.Device{Name: "subnet", IP: "192.0.2.0/24", RadiusSecret: "secret"})
	if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
		t.Fatal(err)
	}
	code, reply := l.p.radius(context.Background(), l.request, l.cfg.Devices[0])
	if code != 200 || reply["Filter-Id"] != "WEB" {
		t.Fatal(code, reply)
	}
	for _, session := range l.p.sessions {
		out := l.form(session.token, l.p.cfg.Origin, url.Values{"method": {"password"}, "username": {"alice"}, "password": {"correct"}})
		if out.Code != 303 || l.commands != 1 {
			t.Fatal("inherited secret did not authorize reauthentication")
		}
	}
}
