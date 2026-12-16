package sidecar

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

func approvalOnlyLab(t *testing.T) (*portalLab, gatewayTestClient, string) {
	t.Helper()
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.Password, cfg.WeCom, cfg.Teams, cfg.ExternalApproval = false, false, false, false
	cfg.EmailDomains = nil
	cfg.SponsorUsers = []string{"alice"}
	cfg.SponsorGroup = ""
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	return l, c, c.start("198.51.100.111")
}

func TestPortalApprovalMinutes(t *testing.T) {
	now := time.Unix(1770000000, 0)
	s := portalSession{expires: now.Add(5 * time.Minute)}
	if s.approvalMinutes(now) != 5 || s.approvalMinutes(now.Add(4*time.Minute+time.Second)) != 1 || s.approvalMinutes(now.Add(8*time.Minute)) != 0 {
		t.Fatal("incorrect pending request lifetime")
	}
	s.pass.username = "temporary"
	s.pass.expires = now.Add(64 * time.Second)
	if s.approvalMinutes(now) != 2 || s.approvalMinutes(now.Add(64*time.Second)) != 0 {
		t.Fatal("approval must respect an earlier guest account deadline")
	}
}

func TestPortalSelfApplication(t *testing.T) {
	l, c, path := approvalOnlyLab(t)
	p := l.p
	if !p.Runtime().SponsorEnabled {
		t.Fatal("missing reviewer URL capability")
	}
	page := c.request("GET", path, "", "", 200)
	if !strings.Contains(page, "提交访客申请") || strings.Contains(page, `name="password"`) || strings.Contains(page, `http-equiv="refresh"`) {
		t.Fatal("initial page must not prompt for a password or refresh during typing")
	}
	c.request("POST", path, "", "method=password&username=alice&password=correct", 403)
	s, _ := p.lookup(strings.TrimPrefix(path, "/portal/"))
	const body = "method=request-sponsor&applicant=Guest%3Ctest%3E&purpose=meeting"
	c.request("POST", "/portal/"+s.scan, "", body, 403)
	if l.form(s.token, "https://wrong.test", url.Values{"method": {"request-sponsor"}, "applicant": {"Visitor"}}).Code != 403 {
		t.Fatal("cross-origin submission")
	}
	for _, input := range []string{"", "%00", "%0Dhello%0Athere", strings.Repeat("a", 65)} {
		c.request("POST", path, "", "method=request-sponsor&applicant="+input, 200)
	}
	if len(p.sponsorRequests(s.version, map[string]bool{"": true})) != 0 {
		t.Fatal("GET or invalid input created a request")
	}
	c.request("POST", path, "", body, 303)
	c.request("POST", path, "", body+"-changed", 303)
	if reqs := p.sponsorRequests(s.version, map[string]bool{"": true}); len(reqs) != 1 || reqs[0].Purpose != "meeting" || reqs[0].ID != s.scan {
		t.Fatalf("pending: %+v", reqs)
	}
	if list := c.request("GET", "/portal/api/gateways/branch/grants", portalTestGatewayKey, "", 200); strings.Contains(list, s.token) {
		t.Fatal("submission granted access")
	}
	page = c.request("GET", path+"/approval", "", "", 200)
	if !strings.Contains(page, "审批剩余约 5 分钟") || strings.Contains(page, "本次接入授权至") {
		t.Fatal("pending time must be identified as approval time")
	}
	if !strings.Contains(page, "正在等待员工审批") || !strings.Contains(page, `http-equiv="refresh"`) || !strings.Contains(page, "/qr") {
		t.Fatal("missing application status")
	}
	page = c.request("GET", "/portal/"+s.scan, "", "", 200)
	if !strings.Contains(page, "Guest&lt;test&gt;") || !strings.Contains(page, `value="deny"`) {
		t.Fatal("scan did not show escaped visitor and decision controls")
	}
	for _, user := range []string{"bob", "unknown"} {
		c.request("POST", "/portal/"+s.scan, "", "method=sponsor&decision=deny&password=correct&username="+user, 200)
	}
	denied, _ := p.lookup(s.token)
	if denied.state != "pending" {
		t.Fatal("invalid reviewer denied guest")
	}
	c.request("POST", "/portal/"+s.scan, "", "method=sponsor&decision=approve&password=correct&username=alice", 303)
	s2, _ := p.lookup(s.token)
	if s2.state != "reauth" || s2.subject != "guest:"+s.key.mac || s2.actor != "alice" || len(p.sponsorRequests(s.version, map[string]bool{"": true})) != 0 {
		t.Fatal("incorrect guest authorization")
	}
	c.request("POST", "/portal/"+s.scan, "", "method=sponsor&decision=deny&password=correct&username=alice", 410)
	c.request("PUT", "/portal/api/gateways/branch/grants/"+s.token, portalTestGatewayKey, "", 204)
	page = c.request("GET", path+"/approval", "", "", 200)
	if !strings.Contains(page, "已连接访客网络") || strings.Contains(page, "审批剩余") ||
		!strings.Contains(page, "本次接入授权至 "+s2.expires.Local().Format("2006-01-02 15:04:05")) {
		t.Fatal("missing gateway acknowledgement")
	}
}

func TestPortalExpiredSponsorApplicationCannotGrantAccess(t *testing.T) {
	l, c, path := approvalOnlyLab(t)
	token := strings.TrimPrefix(path, "/portal/")
	initial, ok := l.p.lookup(token)
	if !ok {
		t.Fatal("missing gateway session")
	}
	const application = "method=request-sponsor&applicant=Guest&purpose=meeting"
	c.request("POST", path, "", application, 303)
	c.request("POST", path, "", application, 303)
	s, ok := l.p.lookup(token)
	if !ok || s.submitted.IsZero() || !s.expires.Equal(initial.expires) {
		t.Fatal("submitting or retrying must keep the original session deadline")
	}
	allowed := map[string]bool{s.portalPath: true}
	if pending := l.p.sponsorRequests(s.version, allowed); len(pending) != 1 || pending[0].ID != s.scan {
		t.Fatal("expected a pending application before expiry")
	}

	// The reviewer opened the form while the application was still valid.
	scan := "/portal/" + s.scan
	c.request("GET", scan, "", "", 200)
	l.p.mu.Lock()
	l.p.tokens[token].expires = time.Now().Add(-time.Second)
	l.p.mu.Unlock()
	if len(l.p.sponsorRequests(s.version, allowed)) != 0 {
		t.Fatal("expired application still appears in the inbox")
	}
	c.request("POST", scan, "", "method=sponsor&decision=approve&username=alice&password=correct", 410)
	if grants := c.request("GET", "/portal/api/gateways/branch/grants", portalTestGatewayKey, "", 200); strings.Contains(grants, token) {
		t.Fatal("late approval granted access to an expired session")
	}
}

func TestPortalSponsorInboxAcrossSites(t *testing.T) {
	l := newSharedPortalLab(t, nil)
	const path = "/portal/sponsors?site=global"
	const other = "/portal/sponsors?site=home2"
	const login = "action=login&username=alice&password=correct"
	text := func(response *http.Response) string {
		b, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	request := l.start("global")
	l.request("POST", request, "", "method=request-sponsor&applicant=ReviewMe&purpose=interview", 303)
	id := strings.TrimPrefix(request, "/portal/")
	s, _ := l.sites["global"].lookup(id)
	decision := "action=approve&request=" + s.scan
	for _, body := range []string{"", "action=login&username=bob&password=correct", decision} {
		method := "POST"
		if body == "" {
			method = "GET"
		}
		page := text(l.request(method, path, "", body, 200))
		if strings.Contains(page, "ReviewMe") || !strings.Contains(page, "登录并查看待办") {
			t.Fatal("inbox exposed to unauthorized visitor")
		}
	}
	auth := l.request("POST", path, "", login, 303)
	if auth.Header.Get("Location") != path || len(auth.Cookies()) != 1 {
		t.Fatal("wrong ingress login redirect or missing cookie")
	}
	c := auth.Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatal("unprotected inbox session")
	}
	if page := text(l.request("GET", other, "", "", 200, c)); !strings.Contains(page, "登录并查看待办") {
		t.Fatal("inbox identity crossed sites")
	}
	page := text(l.request("GET", path, "", "", 200, c))
	if !strings.Contains(page, "ReviewMe") || !strings.Contains(page, s.scan) || strings.Contains(page, s.token) {
		t.Fatal("missing request or exposed device ticket")
	}
	l.request("POST", path, "", "action=approve&request="+s.token, 200, c)
	if live, _ := l.sites["global"].lookup(id); live.state != "pending" {
		t.Fatal("wrong request token accepted")
	}
	page = text(l.request("POST", path, "", decision, 200, c))
	if !strings.Contains(page, "已批准") || strings.Contains(page, "ReviewMe") {
		t.Fatal("inbox did not clear")
	}
	l.confirmAccess("global", request)
	l.request("POST", path, "", "action=logout", 303, c)
	if page := text(l.request("GET", path, "", "", 200, c)); !strings.Contains(page, "登录并查看待办") {
		t.Fatal("logout didn't clear session")
	}
}

func TestPortalReviewerRevocationAndDenial(t *testing.T) {
	l, c, path := approvalOnlyLab(t)
	s, _ := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
	c.request("POST", path, "", "method=request-sponsor&applicant=ReviewMe", 303)
	review := func(body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/portal/sponsors", strings.NewReader(body))
		r.Header.Set("Origin", l.p.cfg.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		l.p.handler().ServeHTTP(w, r)
		return w
	}
	cookie := review("action=login&username=alice&password=correct", nil).Result().Cookies()[0]
	page := review("action=deny&request="+s.scan, cookie)
	if !strings.Contains(page.Body.String(), "已拒绝") || !strings.Contains(c.request("GET", path, "", "", 200), "申请未通过") {
		t.Fatal("approved reviewer did not reject")
	}
	c.request("POST", path, "", "method=request-sponsor&applicant=again", 410)
	l.cfg.Portal.SponsorUsers = nil
	l.cfg.Portal.SponsorGroup = "other"
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	page = review("action=approve&request="+s.scan, cookie)
	if !strings.Contains(page.Body.String(), "已过期") || l.p.reviewerAuthorized(context.Background(), portalReviewer{actor: "alice", source: "local", expires: time.Now().Add(time.Minute), version: s.version}) {
		t.Fatal("revoked reviewer still signed in")
	}
}

func TestGuestCannotReviewThroughInboxOrScan(t *testing.T) {
	l := gatewayLab(t)
	c := gatewayTestClient{t, l}
	l.cfg.Portal.SponsorUsers = []string{"alice"}
	l.cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Training", PortalPath: "training", Password: true, GuestGroup: "Visitors",
	}}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	const login = "action=login&username=alice&password=correct"
	auth := l.form("sponsors", l.p.cfg.Origin, url.Values{"action": {"login"}, "username": {"alice"}, "password": {"correct"}})
	if auth.Code != 303 || len(auth.Result().Cookies()) != 1 {
		t.Fatal("staff login failed")
	}
	cookie := auth.Result().Cookies()[0]
	l.cfg.Users[0].Groups = []string{"staff", "VISITORS"}
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	path := c.start("198.51.100.111")
	c.request("POST", path, "", "method=request-sponsor&applicant=PrivateName", 303)
	s, _ := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
	// A real email link is only a filter. Neither forged form fields nor a
	// cookie obtained before the account change grants employee privileges.
	inbox := l.p.inboxPath("default", approvalItem(s.scan))
	const spoof = "&source=local&groups=staff&guest_group=other&actor=employee"
	page := c.request("POST", inbox, "", login+spoof, 200)
	if strings.Contains(page, "PrivateName") || !strings.Contains(page, "登录并查看待办") {
		t.Fatal("guest accessed a pending application through the email link")
	}
	for _, decision := range []string{"approve", "deny"} {
		r := httptest.NewRequest("POST", inbox, strings.NewReader("action="+decision+"&request="+s.scan+spoof))
		r.Header.Set("Origin", l.p.cfg.Origin)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		l.p.handler().ServeHTTP(w, r)
		if w.Code != 200 || strings.Contains(w.Body.String(), "PrivateName") || !strings.Contains(w.Body.String(), "登录并查看待办") {
			t.Fatal("old reviewer session remained active")
		}
		c.request("POST", "/portal/"+s.scan, "", "method=sponsor&decision="+decision+"&username=alice&password=correct"+spoof, 200)
		if live, ok := l.p.lookup(s.token); !ok || live.state != "pending" {
			t.Fatalf("guest could %s an application", decision)
		}
	}
}

func TestPortalRejectedCWAStaysDenied(t *testing.T) {
	l := newPortalLab(t)
	w := l.form(l.scan, l.p.cfg.Origin, url.Values{"method": {"sponsor"}, "decision": {"deny"}, "username": {"alice"}, "password": {"correct"}})
	if w.Code != 303 || l.commands != 0 {
		t.Fatal("deny must not trigger reauth")
	}
	if code, _ := l.p.radius(context.Background(), l.request, l.cfg.Devices[0]); code != 403 {
		t.Fatal("RADIUS accepted denied session")
	}
}
