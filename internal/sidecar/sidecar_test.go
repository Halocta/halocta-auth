package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"halocta/internal/acct"
	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/mschap"
	"halocta/internal/otp"
	"halocta/internal/snapshot"
)

var fastParams = identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}

type radiusSink struct {
	mu   sync.Mutex
	seen []model.RadiusAcctEvent
}

func (s *radiusSink) Write(_ context.Context, batch []model.RadiusAcctEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, batch...)
	return nil
}

func fixture(t *testing.T, devices ...model.Device) (http.Handler, *radiusSink) {
	t.Helper()
	aliceHash, _ := identity.HashWith(fastParams, "secret")
	ntHash := hex.EncodeToString(mschap.NtPasswordHash("secret"))
	bobHash, _ := identity.HashWith(fastParams, "guestpass")
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, model.Config{
		Devices: devices,
		Users: []model.User{
			{Username: "alice", Groups: []string{"wired"}, Hash: aliceHash, NTHash: ntHash},
			{Username: "bob", Groups: []string{"guests"}, Hash: bobHash},
		},
		Policies: []model.Policy{{
			Name: "wired-users", Priority: 10, Enabled: true, Allow: true,
			Match: model.Match{UserGroups: []string{"wired"}, Protocol: "radius"},
			Outputs: model.Outputs{Radius: &model.RadiusAttrs{
				VLAN: "100", SessionTimeout: "3600", FilterID: "wired.in",
			}},
		}},
	}); err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	sink := &radiusSink{}
	w := acct.NewWriter[model.RadiusAcctEvent](sink, "node-1",
		func(e model.RadiusAcctEvent) model.RadiusAcctEvent { e.Node = "node-1"; return e },
		slog.New(slog.NewTextHandler(io.Discard, nil)), 100, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	go w.Start(ctx)
	t.Cleanup(cancel)

	return Handler(Deps{Snap: mgr, Acct: w, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}), sink
}

func post(t *testing.T, h http.Handler, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func TestClientAddressProtocolGate(t *testing.T) {
	h, _ := fixture(t, model.Device{Name: "net", IP: "192.0.2.0/24", RadiusSecret: "range"},
		model.Device{Name: "cli", IP: "192.0.2.8", AuthProtocols: []string{"tacacs"}, TacacsKey: "cli", RadiusSecret: "retained"})
	for _, req := range []struct {
		path, source string
		want         int
	}{
		{"/v1/auth/pap", `"sender_ip":"192.0.2.8"`, 403},
		{"/v1/auth/pap", `"sender_ip":"192.0.2.9"`, 200},
		{"/v1/auth/pap", `"controller_ip":"192.0.2.8"`, 403},
		{"/v1/acct", `"sender_ip":"192.0.2.8"`, 403},
	} {
		code, _ := post(t, h, req.path, `{"username":"alice","method":"pap","password":"secret","nas_ip":"192.0.2.9",`+req.source+`}`)
		if code != req.want {
			t.Errorf("%s: %d, want %d", req.path, code, req.want)
		}
	}
}

func TestPAPAuth(t *testing.T) {
	h, _ := fixture(t)

	code, body := post(t, h, "/v1/auth",
		`{"nas_ip":"10.1.2.3","username":"alice","method":"pap","password":"secret"}`)
	if code != 200 {
		t.Fatalf("accept = %d %s", code, body)
	}
	for _, want := range []string{`"Tunnel-Private-Group-ID":"100"`, `"Session-Timeout":"3600"`, `"Filter-Id":"wired.in"`} {
		if !strings.Contains(body, want) {
			t.Errorf("reply attrs missing %s: %s", want, body)
		}
	}

	code, body = post(t, h, "/v1/auth",
		`{"nas_ip":"10.1.2.3","username":"alice","method":"pap","password":"wrong"}`)
	if code != 403 || !strings.Contains(body, "invalid credentials") {
		t.Fatalf("wrong password = %d %s", code, body)
	}
	code, _ = post(t, h, "/v1/auth",
		`{"nas_ip":"10.1.2.3","username":"nobody","method":"pap","password":"secret"}`)
	if code != 403 {
		t.Fatalf("unknown user = %d", code)
	}
}

func TestTTLSPAPRequiresEnabledSiteAndTunnelEndpoint(t *testing.T) {
	hash, err := identity.HashWith(fastParams, "test-password")
	if err != nil {
		t.Fatal(err)
	}
	mgr := &snapshot.Manager{}
	cfg := model.Config{
		Site:  &model.SiteSettings{RadiusTTLSPAP: true},
		Users: []model.User{{Username: "alice", Hash: hash}},
		Policies: []model.Policy{{
			Name: "tunnel", Enabled: true, Allow: true,
			Match: model.Match{Rules: []model.Condition{{Field: "radius_method", Values: []string{"ttls-pap"}}}},
		}},
	}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	h := Handler(Deps{Snap: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	check := func(path, peer, body string, want int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("%s from %s: got %d, want %d", path, peer, rec.Code, want)
		}
	}
	const (
		loopback    = "127.0.0.1:4000"
		path        = "/v1/auth/ttls-pap"
		credentials = `{"username":"alice","password":"test-password"}`
	)
	check(path, loopback, credentials, http.StatusOK)
	check(path, "192.0.2.10:4000", credentials, http.StatusForbidden)
	check("/v1/auth", loopback, `{"username":"alice","password":"test-password","method":"ttls-pap"}`, http.StatusForbidden)
	check("/v1/auth/pap", loopback, credentials, http.StatusForbidden)
	cfg.Site.RadiusTTLSPAP = false
	if err := mgr.Load(2, cfg); err != nil {
		t.Fatal(err)
	}
	check(path, loopback, credentials, http.StatusForbidden)
}

func TestPolicyDeniesUnmatchedUser(t *testing.T) {
	h, _ := fixture(t)
	code, body := post(t, h, "/v1/auth",
		`{"nas_ip":"10.1.2.3","username":"bob","method":"pap","password":"guestpass"}`)
	if code != 403 || !strings.Contains(body, "not authorized") {
		t.Fatalf("bob = %d %s", code, body)
	}
}

func TestPAPCacheDoesNotSurviveSnapshotReplacement(t *testing.T) {
	mgr := &snapshot.Manager{}
	hash, _ := identity.HashWith(fastParams, "first-password")
	cfg := model.Config{Users: []model.User{{Username: "alice", Hash: hash}}}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	cache, err := newPAPCache(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, result := cache.check(context.Background(), mgr.Get(), "alice", "first-password"); result != snapshot.VerdictGranted {
		t.Fatal("valid password denied")
	}
	if len(cache.items) != 1 {
		t.Fatal("successful local password check was not cached")
	}
	cfg.Users[0].Hash, _ = identity.HashWith(fastParams, "second-password")
	if err := mgr.Load(2, cfg); err != nil {
		t.Fatal(err)
	}
	if _, result := cache.check(context.Background(), mgr.Get(), "alice", "first-password"); result == snapshot.VerdictGranted {
		t.Fatal("old password accepted after snapshot replacement")
	}
}

func TestMFAChallengeBindingAndConsumption(t *testing.T) {
	issued := papBinding{username: "alice", nas: "192.0.2.10", sender: "192.0.2.10"}
	other := issued
	other.sender = "192.0.2.11"
	challenges := &challenges{items: make(map[string]challenge)}
	snap := &snapshot.Snapshot{}
	now := time.Now()
	token, err := challenges.issue(issued, snap, now, snapshot.Resolved{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := challenges.consume(token, other, snap, now); ok {
		t.Fatal("challenge accepted from another RADIUS client")
	}
	_, first := challenges.consume(token, issued, snap, now)
	_, second := challenges.consume(token, issued, snap, now)
	if !first || second {
		t.Fatal("challenge must work exactly once for its original client")
	}
	token, err = challenges.issue(issued, snap, now, snapshot.Resolved{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := challenges.consume(token, issued, snap, now.Add(91*time.Second)); ok {
		t.Fatal("expired challenge accepted")
	}
}

func TestMSCHAPv2Auth(t *testing.T) {
	h, _ := fixture(t)
	const (
		authChal = "0123456789abcdef0123456789abcdef"
		peerChal = "fedcba9876543210fedcba9876543210"
	)
	ntHash := mschap.NtPasswordHash("secret")
	a, _ := hex.DecodeString(authChal)
	p, _ := hex.DecodeString(peerChal)
	response := mschap.NtChallengeResponse(mschap.ChallengeHash(p, a, "alice"), ntHash)

	// Raw 50-byte MS-CHAP2-Response wire value (ident, flags, peer 16,
	// reserved 8, NT response 24) — what rlm_rest sends via %{hex:...}.
	raw := make([]byte, 50)
	raw[0] = 7 // ident
	copy(raw[2:18], p)
	copy(raw[26:50], response)

	body := `{"nas_ip":"10.1.2.3","username":"alice","method":"mschapv2",` +
		`"mschapv2":{"response":"` + hex.EncodeToString(raw) + `","auth_challenge":"` + authChal + `"}}`
	code, respBody := post(t, h, "/v1/auth", body)
	if code != 200 || !strings.Contains(respBody, "MS-CHAP2-Success") {
		t.Fatalf("mschap accept = %d %s", code, respBody)
	}
	// The success value is 0x-prefixed hex: ident byte + "S=..." message.
	// It must verify per RFC 2759.
	start := strings.Index(respBody, `"MS-CHAP2-Success":"0x`)
	if start < 0 {
		t.Fatalf("no 0x success value: %s", respBody)
	}
	hexStart := start + len(`"MS-CHAP2-Success":"0x`)
	value, _ := hex.DecodeString(respBody[hexStart : hexStart+86]) // 43 bytes
	if value[0] != 7 {
		t.Fatalf("ident = %d, want 7", value[0])
	}
	msg := string(value[1:])
	if !mschap.VerifySuccessMessage(mschap.HashNtPasswordHash(ntHash), response, p, a, "alice", msg) {
		t.Fatalf("mschap2_success does not verify: %q", msg)
	}

	// Legacy split-field form still works.
	legacy := `{"nas_ip":"10.1.2.3","username":"alice","method":"mschapv2",` +
		`"mschapv2":{"ident":1,"nt_response":"` + hex.EncodeToString(response) +
		`","peer_challenge":"` + peerChal + `","auth_challenge":"` + authChal + `"}}`
	if code, _ := post(t, h, "/v1/auth", legacy); code != 200 {
		t.Fatal("legacy split fields rejected")
	}

	// Tampered response rejected; bob has no NT hash mirror.
	tampered := append([]byte(nil), raw...)
	tampered[49] ^= 0xff
	bad := `{"nas_ip":"10.1.2.3","username":"alice","method":"mschapv2",` +
		`"mschapv2":{"response":"` + hex.EncodeToString(tampered) + `","auth_challenge":"` + authChal + `"}}`
	if code, _ := post(t, h, "/v1/auth", bad); code != 403 {
		t.Fatalf("tampered response accepted: %d", code)
	}
	bob := `{"nas_ip":"10.1.2.3","username":"bob","method":"mschapv2",` +
		`"mschapv2":{"response":"` + hex.EncodeToString(raw) + `","auth_challenge":"` + authChal + `"}}`
	if code, _ := post(t, h, "/v1/auth", bob); code != 403 {
		t.Fatalf("user without NT hash accepted: %d", code)
	}
}

func TestAcctEndpoint(t *testing.T) {
	h, sink := fixture(t)
	code, _ := post(t, h, "/v1/acct",
		`{"nas_ip":"10.1.2.3","nas_identifier":"sw1","username":"alice","session_id":"S-1",`+
			`"status":"Start","framed_ip":"192.0.2.9","session_time":"120","input_octets":"2048","output_octets":"512"}`)
	if code != 204 {
		t.Fatalf("acct = %d", code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sink.mu.Lock()
		n := len(sink.seen)
		sink.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.seen) != 1 {
		t.Fatalf("sink got %d events", len(sink.seen))
	}
	ev := sink.seen[0]
	if ev.Node != "node-1" || ev.Status != "start" || ev.SessionID != "S-1" ||
		ev.SessionTime != 120 || ev.InputOctets != 2048 {
		t.Fatalf("event = %+v", ev)
	}
}

// TestUserZoneAuthorization: a policy limited to a time range set to the
// user's zone evaluates in that zone on both credential paths — the zone
// comes from the directory result for PAP and from the local record for
// MS-CHAPv2 — and refuses users without a zone or outside the window in
// their own zone.
func TestUserZoneAuthorization(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	// A two-hour window around the Shanghai clock: the test runs inside it
	// there and (eight hours off) outside it in UTC.
	now := time.Now().In(shanghai)
	hash, _ := identity.HashWith(fastParams, "secret")
	ntHash := hex.EncodeToString(mschap.NtPasswordHash("secret"))
	mgr := &snapshot.Manager{}
	err = mgr.Load(1, model.Config{
		Users: []model.User{
			{Username: "papz", Groups: []string{"wired"}, Hash: hash, TZ: "Asia/Shanghai"},
			{Username: "msz", Groups: []string{"wired"}, Hash: hash, NTHash: ntHash, TZ: "Asia/Shanghai"},
			{Username: "utc", Groups: []string{"wired"}, Hash: hash, TZ: "UTC"},
			{Username: "none", Groups: []string{"wired"}, Hash: hash},
		},
		Policies: []model.Policy{{
			Name: "wired-hours", Priority: 10, Enabled: true, Allow: true,
			Match: model.Match{UserGroups: []string{"wired"}, Protocol: "radius", Time: &model.TimeWindow{
				Start: now.Add(-time.Hour).Format("15:04"), End: now.Add(time.Hour).Format("15:04"),
				TZ: model.TimeZoneUser,
			}},
		}},
	})
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	h := Handler(Deps{Snap: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})

	const authChal, peerChal = "0123456789abcdef0123456789abcdef", "fedcba9876543210fedcba9876543210"
	a, _ := hex.DecodeString(authChal)
	p, _ := hex.DecodeString(peerChal)
	// mschapBody builds the raw 50-byte MS-CHAP2-Response wire value for a
	// user whose password is "secret" (see TestMSCHAPv2Auth).
	mschapBody := func(user string) string {
		response := mschap.NtChallengeResponse(mschap.ChallengeHash(p, a, user), mschap.NtPasswordHash("secret"))
		raw := make([]byte, 50)
		raw[0] = 7
		copy(raw[2:18], p)
		copy(raw[26:50], response)
		return `{"nas_ip":"10.1.2.3","username":"` + user + `","method":"mschapv2",` +
			`"mschapv2":{"response":"` + hex.EncodeToString(raw) + `","auth_challenge":"` + authChal + `"}}`
	}
	papBody := func(user string) string {
		return `{"nas_ip":"10.1.2.3","username":"` + user + `","method":"pap","password":"secret"}`
	}
	for _, tc := range []struct {
		name, body string
		want       int
		why        string
	}{
		{"PAP, own zone", papBody("papz"), 200, "inside the window in the user's zone"},
		{"MS-CHAPv2, own zone", mschapBody("msz"), 200, "inside the window in the user's zone"},
		{"PAP, other zone", papBody("utc"), 403, "outside the window in the user's zone"},
		{"MS-CHAPv2, no zone", mschapBody("none"), 403, "no zone set"},
	} {
		code, body := post(t, h, "/v1/auth", tc.body)
		if code != tc.want {
			t.Errorf("%s: code = %d (%s), want %d: %s", tc.name, code, tc.why, tc.want, body)
		}
	}
}

func TestDualRoleNASProtocolMFA(t *testing.T) {
	const key = "JBSWY3DPEHPK3PXP"
	hash, err := identity.HashWith(fastParams, "secret")
	if err != nil {
		t.Fatal(err)
	}
	mgr := &snapshot.Manager{}
	cfg := model.Config{
		Users:        []model.User{{Username: "bound", Hash: hash, MFASecret: key}, {Username: "unbound", Hash: hash}},
		MFAProtocols: model.MFAProtocols{"radius": model.MFARequired, "tacacs": model.MFAOff},
		Policies: []model.Policy{
			{Name: "Wi-Fi", Priority: 1, Enabled: true, Allow: true, Match: model.Match{Protocol: "radius", Rules: []model.Condition{{Field: "nas_port_type", Values: []string{"Wireless-802.11"}}}}, Outputs: model.Outputs{MFA: model.MFAOff}},
			{Name: "VPN and other access", Priority: 2, Enabled: true, Allow: true, Match: model.Match{Protocol: "radius"}},
		},
	}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	h := Handler(Deps{Snap: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	check := func(user, port, pass, state string, status int) string {
		t.Helper()
		args, _ := json.Marshal(map[string]string{"nas_ip": "192.0.2.1", "sender_ip": "192.0.2.1", "username": user, "port_type": port, "password": pass, "state": state})
		code, body := post(t, h, "/v1/auth/pap", string(args))
		if code != status {
			t.Fatalf("user %s port %s: %d %s", user, port, code, body)
		}
		var reply map[string]string
		if err := json.Unmarshal([]byte(body), &reply); err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(reply["State"], "0x")
	}
	if check("bound", "19", "secret", "", 200) != "" {
		t.Fatal("wireless exception prompted for OTP")
	}
	check("bound", "Wireless-802.11", "wrong", "", 403)
	check("unbound", "Virtual", "secret", "", 403)
	for _, port := range []string{"Virtual", "", "unknown"} {
		state := check("bound", port, "secret", "", 200)
		if state == "" {
			t.Fatalf("missing OTP challenge for port %q", port)
		}
		code, err := otp.Code(key, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		if check("bound", port, code, state, 200) != "" {
			t.Fatal("verified OTP challenged again")
		}
		check("bound", port, code, state, 403)
	}
}

func TestWired8021XPolicy(t *testing.T) {
	const user = "alice"
	nt := mschap.NtPasswordHash("secret")
	hash, err := identity.HashWith(fastParams, "secret")
	if err != nil {
		t.Fatal(err)
	}
	mgr := &snapshot.Manager{}
	cfg := model.Config{MFAProtocols: model.MFAProtocols{"radius": model.MFARequired}, Site: &model.SiteSettings{RadiusTTLSPAP: true},
		Users:     []model.User{{Username: user, NTHash: hex.EncodeToString(nt), Hash: hash, MFASecret: "JBSWY3DPEHPK3PXP"}},
		Endpoints: []model.Endpoint{{MAC: "02:00:00:00:00:01", Enabled: true}},
		Policies: []model.Policy{{Name: "wired user", Enabled: true, Allow: true, Match: model.Match{Protocol: "radius", Rules: []model.Condition{
			{Field: "nas_port_type", Values: []string{"Ethernet"}}, {Field: "radius_method", Values: []string{"eap-tls", "ttls-pap", "peap-mschapv2"}}}}, Outputs: model.Outputs{MFA: model.MFAOff}}}}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	h := Handler(Deps{Snap: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	challenge := make([]byte, 16)
	peer := make([]byte, 16)
	response := make([]byte, 50)
	copy(response[26:], mschap.NtChallengeResponse(mschap.ChallengeHash(peer, challenge, user), nt))
	material := map[string]string{"response": hex.EncodeToString(response), "auth_challenge": hex.EncodeToString(challenge)}
	for _, tc := range []struct {
		path, user, port, method, password string
		status                             int
	}{
		{"/v1/auth/peap-mschapv2", user, "15", "mschapv2", "", 200},
		{"/v1/auth/peap-mschapv2", user, "", "mschapv2", "", 403},
		{"/v1/auth/peap-mschapv2", user, "Virtual", "mschapv2", "", 403},
		{"/v1/auth", user, "Ethernet", "mschapv2", "", 403},
		{"/v1/auth", user, "Ethernet", "peap-mschapv2", "", 403},
		{"/v1/auth/eap-tls", hex.EncodeToString([]byte(user)), "Ethernet", "", "", 200},
		{"/v1/auth/ttls-pap", user, "15", "", "secret", 200},
		{"/v1/auth/ttls-pap", user, "15", "", "wrong", 403},
		{"/v1/auth/pap", user, "15", "", "secret", 403},
		{"/v1/auth/pap", "02:00:00:00:00:01", "15", "", "", 403},
	} {
		data, _ := json.Marshal(map[string]any{"username": tc.user, "password": tc.password, "method": tc.method, "port_type": tc.port, "nas_ip": "10.1.2.3", "mschapv2": material})
		req := httptest.NewRequest("POST", tc.path, strings.NewReader(string(data)))
		req.RemoteAddr = "127.0.0.1:1099"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.status {
			t.Errorf("%s %s %s: %d %s", tc.path, tc.method, tc.port, w.Code, w.Body)
		}
	}
}
