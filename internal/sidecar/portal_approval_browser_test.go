//go:build portal_browser

package sidecar

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/otp"
)

func TestPortalApprovalBrowser(t *testing.T) {
	for _, scenario := range []string{"system-approve", "system-deny", "email-approve", "email-failure"} {
		t.Run(scenario, func(t *testing.T) { testPortalApprovalBrowser(t, scenario) })
	}
}

func testPortalApprovalBrowser(t *testing.T, scenario string) {
	const site = "global"
	const recipient = "alice@example.org"
	const inbox = unifiedTestOrigin + "/portal/sponsors?site=global&portal=reception"
	lab := newSharedPortalLab(t, nil)
	p := lab.sites[site]
	cfg := gatewayLab(t).cfg
	profile := model.PortalSettings{
		PortalName: "Reception", PortalPath: "reception", SourceNetworks: []string{"198.51.100.0/25"},
		GuestGroup: "guests", GuestRegistration: "approval", SponsorUsers: []string{"alice"},
		RegistrationFields: model.PortalFieldSettings{"name": "required", "purpose": "required"},
	}
	mail := strings.HasPrefix(scenario, "email-")
	if mail {
		profile.SponsorNotification = "email"
		profile.Recipients = []model.PortalRecipient{{Source: "local", Principal: "alice", Address: recipient}}
	}
	if scenario == "email-approve" {
		secret, err := otp.GenerateSecret()
		if err != nil {
			t.Fatal(err)
		}
		cfg.Users[0].MFASecret = secret
	}
	cfg.Portal.Portals = []model.PortalSettings{profile}
	if err := p.deps.Snap.Load(3, cfg); err != nil {
		t.Fatal(err)
	}
	type notice struct{ to, body string }
	outbox := make(chan notice, 2)
	p.sendNotice = func(to, subject, body string) error {
		outbox <- notice{to, body}
		if scenario == "email-failure" {
			return errors.New("synthetic delivery failure")
		}
		return nil
	}
	started := time.Now()
	path := lab.start(site)
	created := time.Now()
	token := strings.TrimPrefix(path, "/portal/")
	server := httptest.NewTLSServer(lab.entry)
	defer server.Close()
	pin := sha256.Sum256(server.Certificate().RawSubjectPublicKeyInfo)

	// Keep the gateway credential and mail transport in the test process. The
	// browser driver exchanges only stage markers and synthetic input over pipes.
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", "../../deploy/acceptance/portal-approval.cjs", scenario)
	// Do not inherit HTTP proxy settings or deployment configuration in the browser.
	for _, key := range []string{"PATH", "HOME", "LANG", "TMPDIR", "NODE_PATH", "CHROMIUM_EXECUTABLE", "HALOCTA_UI_REVIEW_DIR", "PLAYWRIGHT_BROWSERS_PATH"} {
		if value, ok := os.LookupEnv(key); ok {
			cmd.Env = append(cmd.Env, key+"="+value)
		}
	}
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		if err := cmd.Wait(); err != nil && !t.Failed() {
			t.Fatal(err)
		}
	}()
	events := bufio.NewScanner(output)
	wait := func(stage string) {
		t.Helper()
		if !events.Scan() || events.Text() != stage {
			t.Fatalf("browser did not reach %s", stage)
		}
	}
	send := func(v any) {
		t.Helper()
		if err := json.NewEncoder(input).Encode(v); err != nil {
			t.Fatal(err)
		}
	}
	grants := func() []portalGatewayGrant {
		t.Helper()
		res := lab.request("GET", gatewayPath(site)+"/grants", gatewayKey(site), "", 200)
		var result struct{ Grants []portalGatewayGrant }
		if err := json.NewDecoder(res.Body).Decode(&result); err != nil || result.Grants == nil {
			t.Fatal("invalid gateway authorization response")
		}
		return result.Grants
	}
	send(map[string]any{
		"guest": unifiedTestOrigin + path, "pin": base64.StdEncoding.EncodeToString(pin[:]),
		"port": server.Listener.Addr().(*net.TCPAddr).Port,
	})
	wait("submitted")
	if len(grants()) != 0 {
		t.Fatal("requesting approval must not authorize a guest")
	}
	s, ok := p.lookup(token)
	if !ok || s.state != "pending" || s.submitted.IsZero() || s.portalPath != "reception" {
		t.Fatal("missing pending reception request")
	}
	if s.expires.Before(started.Add(5*time.Minute)) || s.expires.After(created.Add(5*time.Minute)) {
		t.Fatal("the approval window must start with the original gateway request")
	}
	destination := inbox
	if mail {
		expected := "sent"
		if scenario == "email-failure" {
			expected = "failed"
		}
		awaitNotice(t, p, token, expected)
		if len(outbox) != 1 {
			t.Fatal("expected one intercepted approval reminder")
		}
		msg := <-outbox
		_, link, _ := strings.Cut(msg.body, "\n")
		if msg.to != recipient || link != inbox+"&item="+approvalItem(s.scan) {
			t.Fatal("incorrect email recipient or request scope")
		}
		if scenario == "email-approve" {
			destination = link
		}
	} else if s.approvalMail != "" || len(outbox) != 0 {
		t.Fatal("system approval sent an unexpected email")
	}
	code := ""
	if cfg.Users[0].MFASecret != "" {
		code, err = otp.Code(cfg.Users[0].MFASecret, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
	}
	beforeReview := time.Now()
	send(map[string]string{"inbox": destination, "otp": code})
	wait("reviewed")
	s, ok = p.lookup(token)
	if !ok || s.actor != "alice" {
		t.Fatal("review was not recorded against the employee")
	}
	grantedUntil := ""
	if scenario == "system-deny" {
		if s.state != "rejected" {
			t.Fatal("denied request was not rejected")
		}
		if len(grants()) != 0 {
			t.Fatal("rejection must leave the gateway without a grant")
		}
	} else {
		if s.state != "reauth" || s.subject != "guest:"+s.key.mac {
			t.Fatal("approval must wait for the gateway and use the guest identity")
		}
		// gatewayLab sets Session-Timeout to 90 seconds. Approval replaces the
		// pending request deadline, and the ACK must not restart this timer.
		if s.expires.Before(beforeReview.Add(90*time.Second)) || s.expires.After(time.Now().Add(90*time.Second)) {
			t.Fatal("access expiry did not reflect the selected policy")
		}
		lab.confirmAccess(site, path)
		applied := grants()
		if len(applied) != 1 || !applied[0].Applied || applied[0].ID != token || !applied[0].Expires.Equal(s.expires) {
			t.Fatal("gateway confirmation must preserve the original grant and its expiry")
		}
		grantedUntil = applied[0].Expires.Local().Format("2006-01-02 15:04:05 UTC-07:00")
	}
	send(map[string]string{"grantedUntil": grantedUntil})
	wait("complete")
}
