package sidecar

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"halocta/internal/acct"
	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/snapshot"
)

type timedStation struct {
	seconds int
	delay   time.Duration
}

func (s *timedStation) WirelessLease(_ context.Context, req model.WirelessLeaseRequest) (model.WirelessLeaseResult, error) {
	s.seconds = req.Seconds
	time.Sleep(s.delay)
	return model.WirelessLeaseResult{Allowed: true, Token: "reservation"}, nil
}

// Exercise the same sidecar endpoints as external web-auth and 802.1X.
// Fake time makes boundary conditions and the MFA and quota waits exact.
func TestRadiusAccountDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const key = "JBSWY3DPEHPK3PXP"
		hash, err := identity.HashWith(fastParams, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		expiry := time.Now().Add(45 * time.Second)
		cfg := model.Config{
			Devices: []model.Device{{Name: "gateway", IP: "192.0.2.1", Vendor: "fortinet", RadiusSecret: "fixture"}},
			Users: []model.User{
				{Username: "visitor", Hash: hash, ExpiresAt: &expiry},
				{Username: "bound", Hash: hash, ExpiresAt: &expiry, MFASecret: key},
				{Username: "regular", Hash: hash},
			},
			Site:           &model.SiteSettings{RadiusTTLSPAP: true},
			Policies:       []model.Policy{{Name: "access", Enabled: true, Allow: true, Match: model.Match{Protocol: "radius"}}},
			RadiusProfiles: []model.RadiusProfile{{Name: "short", SessionTimeout: "20"}},
		}
		mgr := &snapshot.Manager{}
		station := &timedStation{}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		events := make(accessEvents[model.AuthzEvent], 1)
		writer := acct.NewWriter[model.AuthzEvent](events, "test", nil, log, 8, 1, time.Second)
		go writer.Start(t.Context())
		h := Handler(Deps{Snap: mgr, Wireless: station, PAPCacheTTL: 5 * time.Second, Log: log, AuthzLog: writer})
		var version int64
		load := func(out model.Outputs) {
			t.Helper()
			cfg.Policies[0].Outputs = out
			version++
			if err := mgr.Load(version, cfg); err != nil {
				t.Fatal(err)
			}
		}
		check := func(method, user, password, state string, status int, want string) string {
			t.Helper()
			if method == "eap-tls" {
				user = accessHex(user)
			}
			data, err := json.Marshal(map[string]string{
				"username": user, "password": password, "state": state, "nas_ip": "192.0.2.1", "sender_ip": "192.0.2.1",
				"station_hex": accessHex("02:00:00:00:00:01"), "connect_hex": accessHex("web-auth"),
			})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/auth/"+method, strings.NewReader(string(data)))
			req.RemoteAddr = "127.0.0.1:10100"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			var reply map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &reply); err != nil || w.Code != status {
				t.Fatalf("%s: HTTP %d, want %d, decode %v", method, w.Code, status, err)
			}
			got, _ := reply["Session-Timeout"].(string)
			if got != want || reply["session-timeout"] != nil {
				t.Errorf("%s %s: timeout %v, expected %q", method, user, got, want)
			}
			token, _ := reply["State"].(string)
			// The audit must reflect the actual reply, not the uncapped
			// profile value. No permit event belongs to an MFA challenge.
			synctest.Wait()
			granted := status == http.StatusOK && token == ""
			select {
			case event := <-events:
				var detail struct{ Attributes map[string][]string }
				if err := json.Unmarshal([]byte(event.Detail), &detail); err != nil {
					t.Fatal(err)
				}
				if granted != (event.Result == "permit") || strings.Join(detail.Attributes["Session-Timeout"], ",") != want {
					t.Errorf("unexpected %s event with timeout %v", event.Result, detail.Attributes["Session-Timeout"])
				}
			default:
				if granted {
					t.Error("missing permit event")
				}
			}
			return strings.TrimPrefix(token, "0x")
		}
		standard := model.Outputs{Radius: &model.RadiusAttrs{SessionTimeout: "300"}}
		load(standard)
		check("pap", "regular", "fixture", "", 200, "300")
		check("pap", "visitor", "fixture", "", 200, "45")
		time.Sleep(time.Second)
		check("pap", "visitor", "fixture", "", 200, "44")
		check("ttls-pap", "visitor", "fixture", "", 200, "44")
		check("eap-tls", "visitor", "", "", 200, "44")
		token := check("pap", "bound", "fixture", "", 200, "")
		if token == "" {
			t.Fatal("missing PAP challenge")
		}
		time.Sleep(3 * time.Second)
		code, err := otp.Code(key, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		check("pap", "bound", code, token, 200, "41")
		load(model.Outputs{})
		check("pap", "regular", "fixture", "", 200, "")
		check("pap", "visitor", "fixture", "", 200, "41")
		load(model.Outputs{RadiusProfileRef: "short"})
		check("pap", "visitor", "fixture", "", 200, "20")
		load(model.Outputs{Radius: &model.RadiusAttrs{VendorAttributes: model.RadiusVendorAttributes{"fortinet": {"session-timeout": {"60"}}}}})
		check("pap", "visitor", "fixture", "", 200, "41")
		// A zero-second limit is distinct from an omitted attribute.
		load(model.Outputs{Radius: &model.RadiusAttrs{SessionTimeout: "0"}})
		check("pap", "regular", "fixture", "", 200, "0")
		check("pap", "visitor", "fixture", "", 403, "")
		// Old snapshots and vendor templates may contain a non-scalar value.
		load(model.Outputs{Radius: &model.RadiusAttrs{VendorAttributes: model.RadiusVendorAttributes{"fortinet": {"Session-Timeout": {"15", "60"}}}}})
		check("pap", "visitor", "fixture", "", 403, "")
		load(model.Outputs{Radius: &model.RadiusAttrs{SessionTimeout: "4294967295"}})
		check("pap", "visitor", "fixture", "", 200, "41")
		load(model.Outputs{MaxWirelessDevices: 1})
		station.delay = 2 * time.Second
		check("pap", "visitor", "fixture", "", 200, "39")
		if station.seconds != 41 {
			t.Errorf("reservation was %ds, want 41s", station.seconds)
		}
		time.Sleep(37 * time.Second)
		lateToken := check("pap", "bound", "fixture", "", 200, "")
		if lateToken == "" {
			t.Fatal("missing PAP challenge before expiry")
		}
		check("pap", "visitor", "fixture", "", 403, "")
		lateCode, err := otp.Code(key, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		check("pap", "bound", lateCode, lateToken, 403, "")
		load(standard)
		check("pap", "visitor", "fixture", "", 403, "")
	})
}
