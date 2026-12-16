package sidecar

import (
	"context"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"halocta/internal/identity/identitytest"
	"halocta/internal/model"
	"halocta/internal/otp"
)

// The test directory has an account with the same name as a local employee.
// Only the selected directory object may approve. The directory reference
// need not be present in the node's list of access restrictions.
func portalDirectoryLab(t *testing.T, lab *portalLab) string {
	t.Helper()
	src := identitytest.SponsorAD(t)
	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	lab.cfg.IdentitySources = []model.IdentitySource{src}
	lab.cfg.Users[0].Username = "ray"
	lab.cfg.Portal.SponsorGroup = ""
	lab.cfg.Portal.SponsorUsers = nil
	lab.cfg.Portal.SponsorDirectory = []model.PortalSponsor{{Source: src.Name, Principal: identitytest.SponsorSID}}
	lab.cfg.ManagedFactors = []model.ManagedFactor{{Source: src.Name, Principal: identitytest.SponsorSID, Secret: secret}}
	if err := lab.p.deps.Snap.Load(4, lab.cfg); err != nil {
		t.Fatal(err)
	}
	code, err := otp.Code(secret, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestPortalDirectoryInbox(t *testing.T) {
	lab := newSharedPortalLab(t, nil)
	site := lab.sites["global"]
	base := gatewayLab(t)
	base.p = site
	code := portalDirectoryLab(t, base)
	if !site.Runtime().SponsorEnabled {
		t.Fatal("selected directory employee must enable the approval inbox")
	}
	request := lab.start("global")
	lab.request("POST", request, "", "method=request-sponsor&applicant=Meeting", 303)
	id := strings.TrimPrefix(request, "/portal/")
	s, _ := site.lookup(id)
	const path = "/portal/sponsors?site=global"
	const login = "action=login&username=corp%5Cray&password=" + identitytest.SponsorPassword
	for _, body := range []string{"action=login&username=ray&password=correct", login, login + "&otp=invalid"} {
		result := lab.request("POST", path, "", body, 200)
		b, _ := io.ReadAll(result.Body)
		if strings.Contains(string(b), "Meeting") || !strings.Contains(string(b), "登录并查看待办") {
			t.Fatal("local namesake or missing OTP gave access")
		}
	}
	result := lab.request("POST", path, "", login+"&otp="+code, 303)
	if len(result.Cookies()) != 1 {
		t.Fatal("no reviewer session")
	}
	cookie := result.Cookies()[0]
	site.mu.Lock()
	v := site.reviewers[cookie.Value]
	site.mu.Unlock()
	if v.source != "corp" || v.sid != identitytest.SponsorSID || !v.otpVerified {
		t.Fatal("reviewer did not retain the original identity")
	}
	v.sid = "S-1-5-21-100-200-300-1111"
	if site.reviewerAuthorized(context.Background(), v) {
		t.Fatal("a replacement identity inherited an old approval session")
	}
	result = lab.request("POST", path, "", "action=approve&request="+s.scan, 200, cookie)
	b, _ := io.ReadAll(result.Body)
	if !strings.Contains(string(b), "已批准") {
		t.Fatal("directory reviewer could not approve")
	}
	lab.confirmAccess("global", request)
}

func TestPortalDirectoryScan(t *testing.T) {
	l := newPortalLab(t)
	code := portalDirectoryLab(t, l)
	if rc, _ := l.p.radius(context.Background(), l.request, l.cfg.Devices[0]); rc != 200 {
		t.Fatal(rc)
	}
	var scan string
	for _, s := range l.p.sessions {
		scan = s.scan
	}
	post := func(username, password, decision, otp string) int {
		return l.form(scan, l.p.cfg.Origin, url.Values{"method": {"sponsor"}, "username": {username}, "password": {password}, "otp": {otp}, "decision": {decision}}).Code
	}
	for _, action := range []string{"approve", "deny"} {
		if post("ray", "correct", action, "") == 303 || post("corp\\ray", identitytest.SponsorPassword, action, "") == 303 {
			t.Fatal("accepted a local namesake or a missing OTP")
		}
	}
	if post("ray@lab.example", identitytest.SponsorPassword, "approve", code) != 303 || l.commands != 1 {
		t.Fatal("directory scan approval failed")
	}
	s, ok := l.p.lookup(scan)
	if !ok || s.sponsorSID != identitytest.SponsorSID || s.source != "corp" {
		t.Fatal("CoA session lost reviewer identity")
	}
	if rc, attrs := l.p.radius(context.Background(), l.request, l.cfg.Devices[0]); rc != 200 || attrs["Filter-Id"] != "guests" {
		t.Fatalf("unexpected guest authorization %d %v", rc, attrs)
	}
}
