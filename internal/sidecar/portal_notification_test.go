package sidecar

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/otp"
)

func awaitNotice(t *testing.T, p *Portal, token, status string) {
	t.Helper()
	end := time.Now().Add(2 * time.Second)
	for {
		s, ok := p.lookup(token)
		if ok && s.approvalMail == status {
			return
		}
		if !ok || time.Now().After(end) {
			t.Fatalf("status=%q want=%q", s.approvalMail, status)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPortalSponsorNoticeAndInboxFilters(t *testing.T) {
	lab := newSharedPortalLab(t, nil)
	p := lab.sites["global"]
	cfg := gatewayLab(t).cfg
	expired := time.Now().Add(-time.Hour)
	const secret = "JBSWY3DPEHPK3PXP"
	cfg.Users[0].MFASecret = secret
	cfg.Users = append(cfg.Users, model.User{Username: "other", Hash: cfg.Users[0].Hash, Groups: []string{"staff"}})
	cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Reception", PortalPath: "reception", SourceNetworks: []string{"198.51.100.0/25"},
		GuestGroup: "guests", GuestRegistration: "approval", SponsorUsers: []string{"alice"}, SponsorNotification: "email",
		Recipients: []model.PortalRecipient{
			{Source: "local", Principal: "alice", Address: "alice@example.org"},
			{Source: "local", Principal: "alice", Address: "ALICE@example.org"},
			{Source: "local", Principal: "other", Address: "other@example.org"},
			{Source: "local", Principal: "alice", Address: "old@example.org", ExpiresAt: &expired},
		},
	}}
	if err := p.deps.Snap.Load(3, cfg); err != nil {
		t.Fatal(err)
	}
	type message struct{ address, subject, body string }
	sent := make(chan message, 8)
	p.sendNotice = func(address, subject, body string) error { sent <- message{address, subject, body}; return nil }
	path := lab.start("global")
	token := strings.TrimPrefix(path, "/portal/")
	s, ok := p.lookup(token)
	if !ok {
		t.Fatal("missing ticket")
	}
	form := "method=request-sponsor&applicant=FirstVisitor&purpose=PrivatePurpose"
	lab.request("POST", path, "", form, 303)
	lab.request("POST", path, "", form+"Again", 303)
	awaitNotice(t, p, token, "sent")
	if len(sent) != 1 {
		t.Fatalf("unexpected recipients or duplicate mail: %d", len(sent))
	}
	msg := <-sent
	const all = "/portal/sponsors?site=global"
	const portal = all + "&portal=reception"
	item := fmt.Sprintf("%s&item=%x", portal, sha256.Sum256([]byte(s.scan)))
	if msg.address != "alice@example.org" || !strings.HasSuffix(msg.body, unifiedTestOrigin+item) {
		t.Fatal("unexpected destination or link")
	}
	for _, data := range []string{"FirstVisitor", "PrivatePurpose", s.scan, s.token, s.key.mac, s.clientIP, "alice@"} {
		if strings.Contains(msg.subject+msg.body, data) {
			t.Fatalf("mail includes sensitive field: %q", data)
		}
	}
	text := func(r *http.Response) string {
		t.Helper()
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if status := text(lab.request("GET", path+"/approval", "", "", 200)); !strings.Contains(status, "已向审批人发送邮件提醒") || strings.Contains(status, msg.address) {
		t.Fatal("incorrect applicant status")
	}
	// Add one same-portal item and one for the same reviewer at a different portal.
	submit := func(ip, applicant string) portalSession {
		t.Helper()
		r := lab.request("POST", gatewayPath("global")+"/sessions", gatewayKey("global"), strings.Replace(guestRequest, "198.51.100.10", ip, 1), 200)
		var result struct {
			Login string `json:"login_url"`
		}
		if err := json.NewDecoder(r.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		path := strings.TrimPrefix(result.Login, unifiedTestOrigin)
		lab.request("POST", path, "", "method=request-sponsor&applicant="+applicant, 303)
		s, ok := p.lookup(strings.TrimPrefix(path, "/portal/"))
		if !ok {
			t.Fatal("missing request")
		}
		return s
	}
	same := submit("198.51.100.11", "SecondVisitor")
	other := submit("198.51.100.180", "OtherPortal")
	awaitNotice(t, p, same.token, "sent")
	if len(sent) != 1 || other.approvalMail != "" {
		t.Fatal("mail crossed portal settings")
	}
	const login = "action=login&username=alice&password=correct"
	for _, body := range []string{"action=login&username=other&password=correct", login, "action=approve&request=" + s.scan} {
		r := lab.request("POST", item, "", body, 200)
		if strings.Contains(text(r), "FirstVisitor") {
			t.Fatal("link bypassed portal or MFA checks")
		}
	}
	code, err := otp.Code(secret, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	auth := lab.request("POST", item, "", login+"&otp="+code, 303)
	if auth.Header.Get("Location") != item {
		t.Fatal("login lost filter")
	}
	cookie := auth.Cookies()[0]
	for _, tc := range []struct {
		where                string
		first, second, other bool
	}{
		{all, true, true, true}, {portal, true, true, false}, {item, true, false, false}, {all + "&portal=default", false, false, true},
	} {
		page := text(lab.request("GET", tc.where, "", "", 200, cookie))
		if strings.Contains(page, "FirstVisitor") != tc.first || strings.Contains(page, "SecondVisitor") != tc.second || strings.Contains(page, "OtherPortal") != tc.other {
			t.Fatalf("wrong portal scope %s", tc.where)
		}
		if tc.where == item && !strings.Contains(page, `href="`+all+`"`) {
			t.Fatal("missing full inbox link")
		}
	}
	for _, suffix := range []string{"&portal=default", "&item=bad", "&item=", "&site=home2"} {
		lab.request("GET", portal+suffix, "", "", 400, cookie)
	}
	for _, op := range []string{"approve", "deny"} {
		lab.request("POST", portal, "", "action="+op+"&request="+other.scan, 200, cookie)
		lab.request("POST", item, "", "action="+op+"&request="+same.scan, 200, cookie)
		for _, req := range []portalSession{same, other} {
			live, ok := p.lookup(req.token)
			if !ok || live.state != "pending" {
				t.Fatal("out-of-filter action changed another request")
			}
		}
	}
	if page := text(lab.request("POST", item, "", "action=deny&request="+s.scan, 200, cookie)); !strings.Contains(page, "已拒绝该申请") {
		t.Fatal("matching denial failed")
	}
	if page := text(lab.request("GET", item, "", "", 200, cookie)); !strings.Contains(page, "该申请已处理") || strings.Contains(page, "SecondVisitor") {
		t.Fatal("expired item showed another application")
	}
	if end := lab.request("POST", item, "", "action=logout", 303, cookie); end.Header.Get("Location") != item {
		t.Fatal("logout lost filter")
	}
}

func TestPortalNoticeFailureStillReviewable(t *testing.T) {
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.SponsorUsers = []string{"alice"}
	cfg.SponsorNotification = "email"
	cfg.Recipients = []model.PortalRecipient{{Source: "local", Principal: "alice", Address: "first@example.org"}}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	release := make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	l.p.noticeSlots = make(chan struct{}, 1)
	l.p.sendNotice = func(to, subject, body string) error { <-release; return errors.New("private SMTP detail") }
	path := c.start("198.51.100.80")
	const form = "method=request-sponsor&applicant=Guest"
	c.request("POST", path, "", form, 303)
	token := strings.TrimPrefix(path, "/portal/")
	awaitNotice(t, l.p, token, "sending")
	busy := c.start("198.51.100.90")
	c.request("POST", busy, "", form, 303)
	awaitNotice(t, l.p, strings.TrimPrefix(busy, "/portal/"), "failed")
	close(release)
	awaitNotice(t, l.p, token, "failed")
	page := c.request("GET", path+"/approval", "", "", 200)
	if !strings.Contains(page, "邮件提醒未发出") || strings.Contains(page, "private SMTP detail") {
		t.Fatal("failure status missing or sensitive details leaked")
	}
	s, _ := l.p.lookup(token)
	c.request("POST", "/portal/"+s.scan, "", "method=sponsor&decision=approve&password=correct&username=alice", 303)
	s, _ = l.p.lookup(token)
	if s.state != "reauth" {
		t.Fatal("SMTP failure interfered with review")
	}
}

func TestPortalNoticeLimits(t *testing.T) {
	p := gatewayLab(t).p
	for i := 0; i < 10; i++ {
		if !p.takeNotice("one") {
			t.Fatal(i)
		}
	}
	if p.takeNotice("one") {
		t.Fatal("recipient limit ignored")
	}
	for i := 0; i < 50; i++ {
		if !p.takeNotice(fmt.Sprint(i)) {
			t.Fatal(i)
		}
	}
	if p.takeNotice("new") {
		t.Fatal("node limit ignored")
	}
}
