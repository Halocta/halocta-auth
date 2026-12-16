package sidecar

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/snapshot"
)

func TestSSIDFromNAS(t *testing.T) {
	for _, tc := range []struct{ called, vendor, want string }{
		{"00-11-22-33-44-55:Corp", "", "Corp"},
		{"00:11:22:33:44:55:Lab:东", "", "Lab:东"},
		{"0011.2233.4455: Network ", "", " Network "},
		{"001122334455:Corp", "", "Corp"},
		{"00:11:22:33:44:55", "", ""},
		{"not-a-bssid:Corp", "", ""},
		{"port", "", ""},
		{"", "Corp", "Corp"},
		{"00-11-22-33-44-55:Corp", "Other", ""},
		{"", strings.Repeat("a", 33), ""},
	} {
		attrs := endpointAVPs{CalledHex: hex.EncodeToString([]byte(tc.called)), SSIDHex: hex.EncodeToString([]byte(tc.vendor))}
		if got := attrs.networkSSID(); got != tc.want {
			t.Errorf("%q / %q: got %q, want %q", tc.called, tc.vendor, got, tc.want)
		}
	}
}

func TestSSIDGroupVLAN(t *testing.T) {
	hash, err := identity.HashWith(fastParams, "pw")
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.Config{Users: []model.User{{Username: "staff", Groups: []string{"employees"}, Hash: hash}, {Username: "partner", Groups: []string{"partners"}, Hash: hash}}}
	for i, r := range []struct{ group, ssid, vlan string }{{"employees", "Corp", "100"}, {"partners", "Corp", "200"}, {"employees", "Lab", "300"}} {
		cfg.Policies = append(cfg.Policies, model.Policy{Name: r.group + r.ssid, Enabled: true, Allow: true, Priority: i + 1,
			Match:   model.Match{Protocol: "radius", UserGroups: []string{r.group}, Rules: []model.Condition{{Field: "ssid", Values: []string{r.ssid}}}},
			Outputs: model.Outputs{Radius: &model.RadiusAttrs{VLAN: r.vlan}}})
	}
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	h := Handler(Deps{Snap: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	for _, tc := range []struct{ user, ssid, vlan string }{{"staff", "Corp", "100"}, {"partner", "Corp", "200"}, {"staff", "Lab", "300"}, {"partner", "Lab", ""}, {"staff", "corp", ""}, {"staff", "", ""}} {
		t.Run(tc.user+"/"+tc.ssid, func(t *testing.T) {
			payload := map[string]string{"method": "pap", "username": tc.user, "password": "pw", "nas_ip": "192.0.2.1"}
			if tc.ssid != "" {
				payload["called_hex"] = hex.EncodeToString([]byte("00-11-22-33-44-55:" + tc.ssid))
			}
			b, _ := json.Marshal(payload)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", "/v1/auth", strings.NewReader(string(b))))
			if tc.vlan == "" {
				if w.Code != 403 {
					t.Errorf("want reject, got %d", w.Code)
				}
				return
			}
			var reply map[string]any
			err := json.Unmarshal(w.Body.Bytes(), &reply)
			if w.Code != 200 || err != nil || reply["Tunnel-Private-Group-ID"] != tc.vlan || reply["Tunnel-Type"] != "VLAN" || reply["Tunnel-Medium-Type"] != "IEEE-802" {
				t.Fatalf("wrong grant: %d %s", w.Code, w.Body)
			}
		})
	}
}
