package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"halocta/internal/acct"
	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/snapshot"
)

func accessHex(s string) string { return hex.EncodeToString([]byte(s)) }

func TestAccessTypeBySendingDevice(t *testing.T) {
	for _, c := range []struct {
		name, vendor, method, service string
		attrs                         endpointAVPs
		want                          string
	}{
		{"SSL", "fortinet", "pap", "", endpointAVPs{ConnectHex: accessHex("vpn-ssl"), PortType: "Virtual"}, "vpn-ssl"},
		{"v1", "fortigate", "pap", "", endpointAVPs{ConnectHex: accessHex("vpn-ipsec")}, "vpn-ikev1"},
		{"v2", "fortinet", "mschapv2", "", endpointAVPs{ConnectHex: accessHex("vpn-ikev2")}, "vpn-ikev2"},
		{"portal", "fortinet", "pap", "", endpointAVPs{ConnectHex: accessHex("web-auth"), PortType: "19"}, "portal"},
		{"test", "fortinet", "pap", "", endpointAVPs{ConnectHex: accessHex("test"), PortType: "Virtual"}, "test"},
		{"admin", "fortinet", "pap", "", endpointAVPs{ConnectHex: accessHex("admin-login")}, "management"},
		{"conflicting", "fortinet", "pap", "", endpointAVPs{ConnectHex: accessHex("vpn-ssl"), PortType: "19"}, "unknown"},
		{"other vendor", "h3c", "pap", "", endpointAVPs{ConnectHex: accessHex("vpn-ssl"), PortType: "5"}, ""},
		{"virtual PAP", "cisco", "pap", "", endpointAVPs{PortType: "Virtual"}, ""},
		{"proxy", "cisco-asa", "pap", "", endpointAVPs{ASAClient: "4"}, ""},
		{"access 2", "cisco-asa", "pap", "", endpointAVPs{ASAClient: "2"}, "vpn-ssl"},
		{"accounting 2", "cisco-asa", "", "", endpointAVPs{ASASession: "2"}, "vpn-ikev2"},
		{"LAN-LAN", "cisco-asa", "", "", endpointAVPs{ASASession: "7"}, ""},
		{"wrong stage", "cisco-asa", "pap", "", endpointAVPs{ASASession: "1"}, ""},
		{"anyconnect", "cisco", "mschapv2", "", endpointAVPs{ASAClient: "6"}, "vpn-ikev2"},
		{"Huawei admin", "huawei", "pap", "", endpointAVPs{HuaweiAuth: "7"}, "management"},
		{"Huawei web", "huawei", "pap", "", endpointAVPs{HuaweiAuth: "2"}, "portal"},
		{"Huawei 802.1X", "huawei", "eap-tls", "", endpointAVPs{HuaweiAuth: "3"}, "dot1x"},
		{"Huawei tunnel", "huawei", "pap", "", endpointAVPs{HuaweiAuth: "8"}, ""},
		{"H3C WiFi", "h3c", "peap", "", endpointAVPs{CalledHex: accessHex("00-11-22-33-44-55:office")}, "wireless"},
		{"H3C VLAN", "h3c", "pap", "", endpointAVPs{TunnelType: "13", PortType: "15"}, "wired"},
		{"H3C PPP", "h3c", "", "", endpointAVPs{TunnelType: "3"}, "vpn-l2tp"},
		{"Aruba", "aruba", "eap-tls", "", endpointAVPs{ArubaSSIDHex: accessHex("Guest")}, "wireless"},
		{"Aruba mismatch", "aruba", "eap-tls", "", endpointAVPs{ArubaSSIDHex: accessHex("Guest"), CalledHex: accessHex("00-11-22-33-44-55:Staff")}, ""},
		{"Ruijie AP", "ruijie", "mschapv2", "", endpointAVPs{PortType: "19", CalledHex: accessHex("lobby:staff")}, "wireless"},
		{"Ruijie management", "ruijie", "pap", "NAS-Prompt-User", endpointAVPs{PortType: "5"}, "management"},
		{"Cisco MAB", "cisco", "mab", "Call-Check", endpointAVPs{PortType: "15"}, "mab"},
		{"malformed", "fortinet", "pap", "", endpointAVPs{ConnectHex: "xx"}, ""},
		{"unknown value", "fortinet", "pap", "", endpointAVPs{ConnectHex: accessHex("vpn-private")}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			s, err := snapshot.Build(1, model.Config{Devices: []model.Device{
				{Name: "appliance", IP: "192.0.2.1", Vendor: c.vendor},
				{Name: "other", IP: "192.0.2.2", Vendor: "fortinet"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			e := endpointInfo(authRequest{Method: c.method, Service: c.service, SenderIP: "192.0.2.1", NASIP: "192.0.2.2", endpointAVPs: c.attrs}, s)
			if e == nil {
				e = &model.RadiusEndpointInfo{}
			}
			if e.AccessType != c.want || (c.want != "" && e.AccessEvidence == "") {
				t.Fatalf("got %+v, want %q", e, c.want)
			}
			if c.name == "Ruijie AP" && (e.AP != "lobby" || e.SSID != "staff") {
				t.Fatal(e)
			}
		})
	}
}

func TestAccessLoginAssociation(t *testing.T) {
	l := &recentLogins{items: make(map[loginKey]loginType)}
	now := time.Now()
	start := acctRequest{SenderIP: "192.0.2.1", NASIP: "192.0.2.2", Username: "staff", SessionID: "s", Status: "Start"}
	login := authRequest{SenderIP: start.SenderIP, NASIP: start.NASIP, Username: start.Username, SessionHex: accessHex("s")}
	l.remember(login, &model.RadiusEndpointInfo{AccessType: "vpn-ssl"}, now)
	for _, mutate := range []func(*acctRequest){
		func(r *acctRequest) { r.SenderIP = "192.0.2.8" }, func(r *acctRequest) { r.NASIP = "192.0.2.9" },
		func(r *acctRequest) { r.Username = "other" }, func(r *acctRequest) { r.SessionID = "other" }, func(r *acctRequest) { r.Status = "Interim-Update" },
	} {
		other := start
		mutate(&other)
		if e := l.account(other, nil, now); e != nil {
			t.Fatalf("unrelated session matched %+v", other)
		}
	}
	if e := l.account(start, nil, now); e == nil || e.AccessType != "vpn-ssl" || e.AccessEvidence != "Acct-Session-Id" {
		t.Fatal(e)
	}
	if e := l.account(start, &model.RadiusEndpointInfo{AccessType: "wireless"}, now); e.AccessType != "unknown" {
		t.Fatal(e)
	}
	stop := start
	stop.Status = "Stop"
	l.account(stop, nil, now)
	if e := l.account(start, nil, now); e != nil {
		t.Fatalf("after stop: %+v", e)
	}
	l.remember(login, &model.RadiusEndpointInfo{AccessType: "vpn-ssl"}, now)
	if e := l.account(start, nil, now.Add(3*time.Minute)); e != nil {
		t.Fatalf("stale: %+v", e)
	}
}

func TestAccessPolicyAndAccounting(t *testing.T) {
	hash, err := identity.HashWith(fastParams, "pw")
	if err != nil {
		t.Fatal(err)
	}
	mgr := &snapshot.Manager{}
	cfg := model.Config{
		Users:    []model.User{{Username: "staff", Hash: hash}},
		Devices:  []model.Device{{Name: "edge", IP: "192.0.2.20", Vendor: "fortinet", RadiusSecret: "test"}},
		Policies: []model.Policy{{Name: "staff", Enabled: true, Allow: true, Match: model.Match{Protocol: "radius", Rules: []model.Condition{{Field: "access_type", Values: []string{"vpn"}}}}}},
	}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	h := Handler(Deps{Snap: mgr})
	for _, tc := range []struct {
		info string
		want int
	}{{"vpn-ssl", 200}, {"vpn-ikev2", 200}, {"test", 403}, {"admin-login", 403}, {"web-auth", 403}, {"", 403}} {
		body, _ := json.Marshal(map[string]string{"username": "staff", "password": "pw", "port_type": "Virtual", "sender_ip": "192.0.2.20", "nas_ip": "192.0.2.20", "connect_hex": accessHex(tc.info)})
		if code, _ := post(t, h, "/v1/auth/pap", string(body)); code != tc.want {
			t.Errorf("%q got %v", tc.info, code)
		}
	}
	h, sink := fixture(t, cfg.Devices...)
	if code, _ := post(t, h, "/v1/auth/pap", `{"username":"alice","password":"secret","sender_ip":"192.0.2.20","nas_ip":"192.0.2.20","connect_hex":"76706e2d73736c","session_hex":"7331"}`); code != 200 {
		t.Fatal(code)
	}
	if code, _ := post(t, h, "/v1/acct", `{"username":"alice","sender_ip":"192.0.2.20","nas_ip":"192.0.2.20","session_hex":"7331","status":"Start","port_type":"Virtual"}`); code != 204 {
		t.Fatal(code)
	}
	for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
		sink.mu.Lock()
		if len(sink.seen) > 0 {
			e := sink.seen[0].Endpoint
			sink.mu.Unlock()
			if e == nil || e.AccessType != "vpn-ssl" || e.AccessEvidence != "Acct-Session-Id" {
				t.Fatal(e)
			}
			return
		}
		sink.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("missing accounting event")
}

type accessEvents[T any] chan T

func (events accessEvents[T]) Write(_ context.Context, batch []T) error {
	for _, event := range batch {
		events <- event
	}
	return nil
}

func captureAccess[T any](t *testing.T) (*acct.Writer[T], func() T) {
	t.Helper()
	ch := make(accessEvents[T], 8)
	w := acct.NewWriter[T](ch, "test", nil, slog.Default(), 8, 1, time.Second)
	go w.Start(t.Context())
	return w, func() T {
		t.Helper()
		select {
		case v := <-ch:
			return v
		case <-time.After(2 * time.Second):
			t.Fatal("missing event")
			var zero T
			return zero
		}
	}
}

func TestAccessPolicyLabelAfterMatch(t *testing.T) {
	hash, err := identity.HashWith(fastParams, "ok")
	if err != nil {
		t.Fatal(err)
	}
	mgr := &snapshot.Manager{}
	match := model.Match{Protocol: "radius", DeviceIPs: []string{"192.0.2.20"}}
	cfg := model.Config{
		Users:          []model.User{{Username: "staff", Hash: hash}},
		Devices:        []model.Device{{Name: "edge", IP: "192.0.2.20", Vendor: "fortinet", RadiusSecret: "test"}},
		RadiusProfiles: []model.RadiusProfile{{Name: "office", FilterID: "staff"}},
		Policies: []model.Policy{
			{Name: "first", Enabled: true, Match: model.Match{Protocol: "radius", Rules: []model.Condition{{Field: "access_type", Values: []string{"management"}}}}, Outputs: model.Outputs{AccessType: "management"}},
			{Name: "remote", Priority: 1, Enabled: true, Allow: true, Match: match, Outputs: model.Outputs{AccessType: "vpn", RadiusProfileRef: "office"}},
		},
	}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	auth, login := captureAccess[model.AuthEvent](t)
	accounting, session := captureAccess[model.RadiusAcctEvent](t)
	h := Handler(Deps{Snap: mgr, AuthLog: auth, Acct: accounting})
	const base = `"username":"staff","sender_ip":"192.0.2.20","nas_ip":"192.0.2.20","session_hex":"7331"`
	for _, tc := range []struct {
		info, password, kind, observed, policy string
		code                                   int
	}{
		{"", "ok", "vpn", "", "remote", 200},
		{"vpn-ssl", "ok", "vpn", "vpn-ssl", "remote", 200},
		{"web-auth", "ok", "vpn", "portal", "remote", 200},
		{"admin-login", "ok", "management", "management", "first", 403},
		{"", "wrong", "", "", "", 403},
	} {
		code, body := post(t, h, "/v1/auth/pap", "{"+base+`,"password":"`+tc.password+`","connect_hex":"`+accessHex(tc.info)+`"}`)
		if code != tc.code {
			t.Fatalf("%s: %d %s", tc.info, code, body)
		}
		ev := login()
		ep := ev.Endpoint
		if ep == nil {
			ep = &model.RadiusEndpointInfo{}
		}
		if ep.AccessType != tc.kind || ep.ObservedAccessType != tc.observed || ep.AccessPolicy != tc.policy {
			t.Fatalf("%s got %+v, want %+v", tc.info, ep, tc)
		}
		if code != 200 {
			continue
		}
		var reply map[string]any
		if json.Unmarshal([]byte(body), &reply) != nil || len(reply) != 1 || reply["Filter-Id"] != "staff" {
			t.Fatalf("reporting label altered RADIUS response: %s", body)
		}
		if code, _ := post(t, h, "/v1/acct", "{"+base+`,"status":"Start","port_type":"Ethernet"}`); code != 204 {
			t.Fatal(code)
		}
		got := session().Endpoint
		if got == nil || got.AccessType != tc.kind || got.AccessPolicy != tc.policy || got.ObservedAccessType != "wired" || got.AccessEvidence != "Acct-Session-Id" {
			t.Fatalf("session label: %+v", got)
		}
		if code, _ := post(t, h, "/v1/acct", "{"+base+`,"status":"Start","connect_hex":"`+accessHex("vpn-ikev2")+`"}`); code != 204 {
			t.Fatal(code)
		}
		if got := session().Endpoint; got == nil || got.AccessType != "vpn" || got.AccessPolicy != tc.policy {
			t.Fatalf("accounting overrode policy type: %+v", got)
		}
	}
}

func TestAccessMappings(t *testing.T) {
	rule := model.RadiusAccessMapping{Device: "edge", IP: "192.0.2.1", Attribute: "NAS-Identifier", Value: "Remote", Type: "vpn-ssl"}
	other := rule
	other.Attribute, other.Type = "NAS-Port-Id", "management"
	cfg := model.Config{
		RadiusAccessMappings: model.RadiusAccessMappings{rule, other},
		Devices:              []model.Device{{Name: "edge", IP: "192.0.2.1", RadiusSecret: "test"}, {Name: "other", IP: "192.0.2.2", RadiusSecret: "test"}},
	}
	s, err := snapshot.Build(1, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ sender, id, portID, portType, kind, basis string }{
		{"192.0.2.1", "Remote", "", "Virtual", "vpn-ssl", "mapping:NAS-Identifier"},
		{"192.0.2.1", "remote", "", "Virtual", "", ""},
		{"192.0.2.1", "Remote ", "", "Virtual", "", ""},
		{"192.0.2.2", "Remote", "", "Virtual", "", ""},
		{"192.0.2.1", "Remote", "Remote", "Virtual", "unknown", "conflict"},
		{"192.0.2.1", "Remote", "", "19", "wireless", "NAS-Port-Type=Wireless-802.11"},
	} {
		e := endpointInfo(authRequest{SenderIP: tc.sender, NASIP: "192.0.2.1", Method: "pap", NASIdentifierHex: accessHex(tc.id), endpointAVPs: endpointAVPs{PortIDHex: accessHex(tc.portID), PortType: tc.portType}}, s)
		if e == nil || e.AccessType != tc.kind || e.AccessEvidence != tc.basis {
			t.Fatalf("%+v got %+v", tc, e)
		}
	}
	for _, mutate := range []func(*model.RadiusAccessMapping){
		func(r *model.RadiusAccessMapping) { r.IP = "192.0.2.0/24" },
		func(r *model.RadiusAccessMapping) { r.Attribute = "User-Name" },
		func(r *model.RadiusAccessMapping) { r.Value = "Remote " },
		func(r *model.RadiusAccessMapping) { r.Type = "vpn-unregistered" },
		func(r *model.RadiusAccessMapping) { r.Type = "management" },
	} {
		bad := rule
		mutate(&bad)
		if (model.RadiusAccessMappings{rule, bad}).Validate() == nil {
			t.Fatal(bad)
		}
	}
}
