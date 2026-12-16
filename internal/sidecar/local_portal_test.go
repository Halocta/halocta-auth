package sidecar

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/snapshot"
)

func TestFortiGatePortalLocalUserGroup(t *testing.T) {
	hash, err := identity.HashWith(fastParams, "fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.Config{
		Devices: []model.Device{
			{Name: "gateway", IP: "192.0.2.1", Vendor: "fortinet", RadiusSecret: "fixture"},
			{Name: "guest-vdom", ParentDevice: "gateway", IP: "192.0.2.2", VDOM: "guest", Vendor: "fortinet", RadiusSecret: "fixture"},
		},
		Users: []model.User{
			{Username: "visitor", Groups: []string{"Guest"}, Hash: hash},
			{Username: "other", Groups: []string{"Other"}, Hash: hash},
		},
	}
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	h := Handler(Deps{Snap: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	check := func(user, nas, info string, want int) {
		t.Helper()
		body, err := json.Marshal(map[string]string{
			"username": user, "password": "fixture-password", "method": "pap",
			"sender_ip": nas, "nas_ip": nas, "connect_hex": accessHex(info),
		})
		if err != nil {
			t.Fatal(err)
		}
		code, reply := post(t, h, "/v1/auth/pap", string(body))
		if code != want || (want == http.StatusOK && !strings.Contains(reply, `"Session-Timeout":"300"`)) {
			t.Fatalf("%s %s %s: got %d %s, want %d", user, nas, info, code, reply, want)
		}
	}
	// Membership alone must not grant network access.
	check("visitor", "192.0.2.2", "web-auth", http.StatusForbidden)
	cfg.Policies = []model.Policy{{
		Name: "guest-portal", Enabled: true, Allow: true, Priority: 10,
		Match: model.Match{Protocol: "radius", Rules: []model.Condition{
			{Field: "devices", Values: []string{"guest-vdom"}},
			{Field: "user_groups", Values: []string{"Guest"}},
			{Field: "radius_source", Values: []string{"local"}},
			{Field: "access_type", Values: []string{"portal"}},
			{Field: "radius_method", Values: []string{"pap"}},
		}},
		Outputs: model.Outputs{Radius: &model.RadiusAttrs{SessionTimeout: "300"}},
	}}
	if err := mgr.Load(2, cfg); err != nil {
		t.Fatal(err)
	}
	check("visitor", "192.0.2.2", "web-auth", http.StatusOK)
	check("visitor", "192.0.2.1", "web-auth", http.StatusForbidden)
	check("visitor", "192.0.2.2", "vpn-ssl", http.StatusForbidden)
	check("other", "192.0.2.2", "web-auth", http.StatusForbidden)
}
