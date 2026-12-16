package sidecar

import (
	"bytes"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/portalpage"
)

func TestPortalRegistrationFields(t *testing.T) {
	cfg := &model.PortalSettings{
		RegistrationFields:  model.PortalFieldSettings{"name": "hidden", "phone": "required", "email": "required", "company": "optional", "purpose": "hidden"},
		SignupFields:        model.PortalFieldSettings{"company": "required"},
		RegistrationDomains: []string{"corp.example", "blocked.example"}, BlockedDomains: []string{"BLOCKED.example"},
	}
	form := url.Values{"phone": {"+86 139 0000 0000"}, "contact_email": {"test@Corp.example"}}
	values, msg := registration(form, cfg, "self-register")
	if msg != "" || visitorName(values) != "访客" || values["email"] != "test@Corp.example" {
		t.Fatal(msg, values)
	}
	for _, bad := range []url.Values{
		{"applicant": {"someone"}}, {"purpose": {"bypass"}}, {"phone": {"abc123"}}, {"phone": {"12345", "12345"}}, {"phone": {" "}}, {"contact_email": {"a@blocked.example"}}, {"contact_email": {"Name <a@corp.example>"}}, {"contact_email": {"a@other.example"}}, {"company": {"bad\ntext"}}, {"company": {strings.Repeat("文", 101)}},
	} {
		v, _ := url.ParseQuery(form.Encode())
		for k, values := range bad {
			v[k] = values
		}
		if _, msg := registration(v, cfg, "self-register"); msg == "" {
			t.Errorf("accepted %v", bad)
		}
	}
	for _, bad := range []model.PortalFieldSettings{{"email": "mandatory"}, {"unknown": "hidden"}} {
		if bad.Validate() == nil {
			t.Fatal("allowed bad setting")
		}
	}
}
func TestPortalRegistrationVerification(t *testing.T) {
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.GuestRegistration = "approval"
	cfg.RegistrationFields = model.PortalFieldSettings{"name": "required", "email": "required", "phone": "optional", "company": "optional"}
	cfg.RegistrationCodeMinutes = 2
	cfg.SignupMinutes = 10
	cfg.SignupFields = model.PortalFieldSettings{"company": "required", "email": "required"}
	cfg.SignupCodeMinutes = 1
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	var code string
	l.p.sendCode = func(to, value string) error { code = value; return nil }
	c := gatewayTestClient{t, l}
	path := c.start("198.51.100.101")
	const email = "&contact_email=visitor@example.org"
	const info = email + "&applicant=Guest&company=%3CTest%3E&phone=12345678&purpose=Sales"
	const creds = "&username=tempuser&password=test-valid-password"
	submit := func(body string, status int) string { return c.request("POST", path, "", "method="+body, status) }
	if body := submit("request-sponsor&applicant=Guest", 200); !strings.Contains(body, "请填写邮箱") {
		t.Fatal("missing server validation")
	}
	submit("send-request-sponsor"+email, 200)
	if len(code) != 8 {
		t.Fatal("no code")
	}
	submit("email&email=visitor@example.org&code="+code, 200)
	submit("signup"+info+creds+"&contact_code="+code, 200)
	submit("request-sponsor"+strings.Replace(info, "visitor@", "other@", 1)+"&contact_code="+code, 200)
	submit("request-sponsor"+info+"&contact_code="+code, 303)
	s, _ := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
	if !s.contactVerified || s.registration["company"] != "<Test>" || s.mailCode != "" {
		t.Fatal("unverified application")
	}
	scan := c.request("GET", "/portal/"+s.scan, "", "", 200)
	for _, pii := range []string{"visitor@example.org", "12345678", "&lt;Test&gt;"} {
		if strings.Contains(scan, pii) || strings.Contains(s.auditDetail(), pii) {
			t.Fatal("private details in scan or audit")
		}
	}
	req := l.p.sponsorRequests(s.version, map[string]bool{"": true})
	var buf bytes.Buffer
	if err := portalpage.Render(&buf, model.PortalPage{}, portalpage.View{Inbox: true, Actor: "alice", Requests: req}); err != nil {
		t.Fatal(err)
	}
	for _, str := range []string{"已验证", "visitor@example.org", "12345678", "&lt;Test&gt;", "Sales"} {
		if !strings.Contains(buf.String(), str) {
			t.Fatal("reviewer missing", str)
		}
	}
	path = c.start("198.51.100.102")
	const acct = email + "&company=ACME"
	submit("send-signup"+email, 200)
	l.p.mu.Lock()
	l.p.tokens[strings.TrimPrefix(path, "/portal/")].mailSent = time.Now().Add(-61 * time.Second)
	l.p.mu.Unlock()
	submit("signup"+acct+creds+"&contact_code="+code, 200)
	submit("send-signup"+email, 200)
	submit("signup"+email+creds+"&contact_code="+code, 200)
	submit("signup"+acct+creds+"&contact_code="+code, 303)
	path = c.start("198.51.100.103")
	submit("signup-login"+creds, 303)
}

func TestPortalDeviceCap(t *testing.T) {
	l := gatewayLab(t)
	cfg := l.cfg.Portal
	cfg.SponsorGroup = ""
	cfg.GuestRegistration = "self"
	cfg.RegistrationCodeMinutes = 2
	cfg.RegistrationFields = model.PortalFieldSettings{"email": "required"}
	cfg.SignupMinutes = 60
	cfg.SignupDeviceLimit = 1
	cfg.RegistrationDeviceLimit = 1
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	newSession := func(ip, mac string) string {
		raw := c.request("POST", "/portal/api/gateways/branch/sessions", portalTestGatewayKey, `{"ip":"`+ip+`","mac":"`+mac+`"}`, 200)
		var data struct {
			Login string `json:"login_url"`
		}
		if err := json.Unmarshal([]byte(raw), &data); err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(data.Login, l.p.cfg.Origin)
	}
	const first = "02:01:02:03:04:05"
	const second = "02:01:02:03:04:06"
	const user = "&username=visitor&password=visitor-password"
	one := newSession("198.51.100.111", first)
	c.request("POST", one, "", "method=signup"+user, 303)
	two := newSession("198.51.100.112", second)
	if !strings.Contains(c.request("POST", two, "", "method=signup-login"+user, 200), "设备上限") {
		t.Fatal("second device was not blocked")
	}
	again := newSession("198.51.100.113", first)
	c.request("POST", again, "", "method=signup-login"+user, 303)
	var code string
	l.p.sendCode = func(to, v string) error { code = v; return nil }
	connect := func(ip, mac, email string, status int) string {
		path := newSession(ip, mac)
		contact := "&contact_email=" + email + "&applicant=Visitor"
		c.request("POST", path, "", "method=send-self-register"+contact, 200)
		return c.request("POST", path, "", "method=self-register"+contact+"&contact_code="+code, status)
	}
	connect("198.51.100.114", first, "guest@example.org", 303)
	if !strings.Contains(connect("198.51.100.115", second, "Guest@EXAMPLE.ORG", 200), "设备上限") {
		t.Fatal("email limit bypass")
	}
	connect("198.51.100.116", second, "another@example.org", 303)
}
