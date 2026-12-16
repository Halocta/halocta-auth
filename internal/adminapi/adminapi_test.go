package adminapi

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/session"
	"halocta/internal/store"
)

// memStore is an in-memory AdminStore for unit tests.
type memStore struct {
	mu       sync.Mutex
	cfg      model.Config
	version  int64
	admins   map[string]AdminAccount
	sessions map[string]Session
	// Organizational groups by flavor, so the group endpoints can be
	// exercised (the API reaches them through an optional interface).
	groups     map[string]map[string]store.GroupRecord
	acct       []model.AcctEvent
	radiusAcct []model.RadiusAcctEvent
	audits     []AuditEntry
	// The last filters the log handlers passed down, so tests can check
	// that what the page asks for reaches the store.
	authLogFilter  store.AuthLogFilter
	authzLogFilter store.AuthzLogFilter
	acctFilter     store.AcctFilter
}

func newMemStore(t *testing.T) *memStore {
	t.Helper()
	hash, err := identity.HashWith(identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}, "password1")
	if err != nil {
		t.Fatal(err)
	}
	return &memStore{
		version:  1,
		admins:   map[string]AdminAccount{"admin": {Username: "admin", Hash: hash, Role: "admin"}},
		sessions: map[string]Session{},
		groups:   map[string]map[string]store.GroupRecord{},
	}
}

func (m *memStore) ListGroups(_ context.Context, kind string) ([]store.GroupRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.GroupRecord
	for _, g := range m.groups[kind] {
		out = append(out, g)
	}
	return out, nil
}

func (m *memStore) UpsertGroup(_ context.Context, kind string, g store.GroupRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.groups[kind] == nil {
		m.groups[kind] = map[string]store.GroupRecord{}
	}
	m.groups[kind][g.Name] = g
	return nil
}

func (m *memStore) DeleteGroup(_ context.Context, kind, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.groups[kind][name]; !ok {
		return store.ErrNotFound
	}
	delete(m.groups[kind], name)
	return nil
}

// Like a database read, each device snapshot owns its mutable fields.
func copyTestDevice(d model.Device) model.Device {
	d.AuthProtocols = slices.Clone(d.AuthProtocols)
	d.Groups = slices.Clone(d.Groups)
	if d.Management != nil {
		management := *d.Management
		management.Servers = slices.Clone(management.Servers)
		d.Management = &management
	}
	copyKey := func(info *model.KeyInfo) *model.KeyInfo {
		if info == nil {
			return nil
		}
		key := *info
		if key.Rotation != nil {
			rotation := *key.Rotation
			key.Rotation = &rotation
		}
		return &key
	}
	d.RadiusSecretInfo = copyKey(d.RadiusSecretInfo)
	d.TacacsKeyInfo = copyKey(d.TacacsKeyInfo)
	return d
}

func (m *memStore) LoadConfig(context.Context) (model.Config, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.cfg
	cfg.EndpointGroups = slices.Clone(cfg.EndpointGroups)
	for _, g := range m.groups["endpoint"] {
		cfg.EndpointGroups = append(cfg.EndpointGroups, model.EndpointGroup{Name: g.Name, Parent: g.Parent, Description: g.Description})
	}
	cfg.Devices = slices.Clone(cfg.Devices)
	for i, d := range cfg.Devices {
		cfg.Devices[i] = copyTestDevice(d)
	}
	return cfg, m.version, nil
}

func (m *memStore) ConfigVersion(context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.version, nil
}

func (m *memStore) CreateUser(_ context.Context, u model.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.cfg.Users {
		if existing.Username == u.Username {
			return store.ErrUserExists
		}
	}
	m.cfg.Users = append(m.cfg.Users, u)
	m.version++
	return nil
}

func (m *memStore) UpsertUser(_ context.Context, u model.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Users {
		if m.cfg.Users[i].Username == u.Username {
			m.cfg.Users[i] = u
			m.version++
			return nil
		}
	}
	m.cfg.Users = append(m.cfg.Users, u)
	m.version++
	return nil
}

func (m *memStore) DeleteUser(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Users {
		if m.cfg.Users[i].Username == name {
			m.cfg.Users = append(m.cfg.Users[:i], m.cfg.Users[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) CreateDevice(_ context.Context, d model.Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range m.cfg.Devices {
		if existing.Name == d.Name {
			return store.ErrDeviceExists
		}
	}
	m.cfg.Devices = append(m.cfg.Devices, copyTestDevice(d))
	m.version++
	return nil
}

func (m *memStore) UpsertDevice(_ context.Context, d model.Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Devices {
		if m.cfg.Devices[i].Name == d.Name {
			m.cfg.Devices[i] = copyTestDevice(d)
			m.version++
			return nil
		}
	}
	m.cfg.Devices = append(m.cfg.Devices, copyTestDevice(d))
	m.version++
	return nil
}

func (m *memStore) DeleteDevice(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Devices {
		if m.cfg.Devices[i].Name == name {
			m.cfg.Devices = append(m.cfg.Devices[:i], m.cfg.Devices[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) UpsertIdentitySource(_ context.Context, src model.IdentitySource) error {
	return m.SaveIdentitySource(context.Background(), src, nil)
}
func (m *memStore) SaveIdentitySource(_ context.Context, src model.IdentitySource, expected *int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if expected != nil && *expected != m.version {
		return store.ErrSourceOrderChanged
	}
	for i := range m.cfg.IdentitySources {
		if m.cfg.IdentitySources[i].Name == src.Name {
			m.cfg.IdentitySources[i] = src
			m.version++
			return nil
		}
	}
	m.cfg.IdentitySources = append(m.cfg.IdentitySources, src)
	m.version++
	return nil
}

func (m *memStore) DeleteIdentitySource(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.IdentitySources {
		if m.cfg.IdentitySources[i].Name == name {
			m.cfg.IdentitySources = append(m.cfg.IdentitySources[:i], m.cfg.IdentitySources[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) UpsertPolicy(_ context.Context, p model.Policy) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Policies {
		if m.cfg.Policies[i].Name == p.Name {
			m.cfg.Policies[i] = p
			m.version++
			return nil
		}
	}
	m.cfg.Policies = append(m.cfg.Policies, p)
	m.version++
	return nil
}

func (m *memStore) DeletePolicy(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Policies {
		if m.cfg.Policies[i].Name == name {
			m.cfg.Policies = append(m.cfg.Policies[:i], m.cfg.Policies[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) LookupAdmin(_ context.Context, name string) (AdminAccount, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.admins[name]
	if !ok {
		return a, store.ErrNotFound
	}
	return a, nil
}

func (m *memStore) CreateSession(_ context.Context, s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[string(s.TokenHash)] = s
	return nil
}

func (m *memStore) LookupSession(_ context.Context, tokenHash []byte) (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[string(tokenHash)]
	if !ok {
		return s, store.ErrNotFound
	}
	return s, nil
}

func (m *memStore) DeleteSession(_ context.Context, tokenHash []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sessions, string(tokenHash))
	return nil
}

func (m *memStore) UpsertCommandSet(_ context.Context, cs model.CommandSet) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.CommandSets {
		if m.cfg.CommandSets[i].Name == cs.Name {
			m.cfg.CommandSets[i] = cs
			m.version++
			return nil
		}
	}
	m.cfg.CommandSets = append(m.cfg.CommandSets, cs)
	m.version++
	return nil
}

func (m *memStore) DeleteCommandSet(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.CommandSets {
		if m.cfg.CommandSets[i].Name == name {
			if m.cfg.CommandSets[i].Builtin {
				return errBuiltinCommandSet
			}
			m.cfg.CommandSets = append(m.cfg.CommandSets[:i], m.cfg.CommandSets[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) UpsertTimeRange(_ context.Context, tr model.TimeRange) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.TimeRanges {
		if m.cfg.TimeRanges[i].Name == tr.Name {
			m.cfg.TimeRanges[i] = tr
			m.version++
			return nil
		}
	}
	m.cfg.TimeRanges = append(m.cfg.TimeRanges, tr)
	m.version++
	return nil
}

func (m *memStore) DeleteTimeRange(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.TimeRanges {
		if m.cfg.TimeRanges[i].Name == name {
			m.cfg.TimeRanges = append(m.cfg.TimeRanges[:i], m.cfg.TimeRanges[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

var _ = model.AuthEvent{}

// errBuiltinCommandSet mirrors the PG delete guard for the fake store.
var errBuiltinCommandSet = errors.New("built-in command set cannot be deleted")

func (m *memStore) LookupAuthLog(_ context.Context, f store.AuthLogFilter) ([]model.AuthEvent, error) {
	m.mu.Lock()
	m.authLogFilter = f
	m.mu.Unlock()
	return nil, nil
}

func (m *memStore) LookupAuthzLog(_ context.Context, f store.AuthzLogFilter) ([]model.AuthzEvent, error) {
	m.mu.Lock()
	m.authzLogFilter = f
	m.mu.Unlock()
	return nil, nil
}

// The page's search box, time range and outcome filters are applied by the
// server: the handlers must forward every one of them.
func TestLogHandlersForwardFilters(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	from := time.Now().Add(-time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	query := "q=NetOps&site=site-a&from=" + url.QueryEscape(from)

	if code, _ := call(t, ts, http.MethodGet, "/v1/authlog?protocol=radius&result=failure&endpoint_mac=02-A0-B0-01-02-03&"+query, token, ""); code != 200 {
		t.Fatalf("authlog = %d", code)
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/authzlog?kind=command&result=deny&"+query, token, ""); code != 200 {
		t.Fatalf("authzlog = %d", code)
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/acct?protocol=tacacs&event=session-end&nas_ip=10.0.0.9&"+query, token, ""); code != 200 {
		t.Fatalf("acct = %d", code)
	}

	ms.mu.Lock()
	a, z, c := ms.authLogFilter, ms.authzLogFilter, ms.acctFilter
	ms.mu.Unlock()
	if a.Protocol != "radius" || a.EndpointMAC != "02:a0:b0:01:02:03" || a.Result != "failure" || a.Q != "netops" || a.From.IsZero() || a.Limit != 100 || a.Site != "site-a" {
		t.Errorf("authlog filter = %+v", a)
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/authlog?endpoint_mac=netops", token, ""); code != 400 {
		t.Errorf("invalid endpoint MAC accepted: %d", code)
	}
	if z.Kind != "command" || z.Result != "deny" || z.Q != "netops" || z.From.IsZero() || z.Limit != 100 || z.Site != "site-a" {
		t.Errorf("authzlog filter = %+v", z)
	}
	if c.Event != "session-end" || c.NASIP != "10.0.0.9" || c.Q != "netops" || c.From.IsZero() || c.Limit != 50 || c.Site != "site-a" {
		t.Errorf("acct filter = %+v", c)
	}
	for _, path := range []string{"/v1/authlog", "/v1/authzlog", "/v1/acct"} {
		if code, _ := call(t, ts, http.MethodGet, path+"?from=yesterday", token, ""); code != 400 {
			t.Errorf("%s: non-RFC3339 from accepted (%d)", path, code)
		}
	}
}

func (m *memStore) LookupAcctRadius(_ context.Context, f store.AcctFilter) ([]model.RadiusAcctEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.RadiusAcctEvent
	for _, e := range m.radiusAcct {
		if (f.Username == "" || e.Username == f.Username) && len(out) < f.Limit {
			out = append(out, e)
		}
	}
	return out, nil
}

// The memory store applies the username filter only; the event and
// free-text filters are SQL and are covered by the store tests.
func (m *memStore) LookupAcct(_ context.Context, f store.AcctFilter) ([]model.AcctEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.acctFilter = f
	var out []model.AcctEvent
	for i := len(m.acct) - 1; i >= 0 && len(out) < f.Limit; i-- {
		if f.Username == "" || m.acct[i].Username == f.Username {
			out = append(out, m.acct[i])
		}
	}
	return out, nil
}

func (m *memStore) WriteAudit(_ context.Context, e AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.audits = append(m.audits, e)
	return nil
}

// --- helpers ---

func testServer(t *testing.T) (*httptest.Server, *memStore, *Server) {
	t.Helper()
	ms := newMemStore(t)
	api := NewServer(ms, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	return ts, ms, api
}

// call performs one request and returns status, body and any error.
func call(t *testing.T, ts *httptest.Server, method, path, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func login(t *testing.T, ts *httptest.Server, user, pass string) string {
	t.Helper()
	code, body := call(t, ts, http.MethodPost, "/v1/login", "", `{"username":"`+user+`","password":"`+pass+`"}`)
	if code != http.StatusOK {
		t.Fatalf("login as %s = %d: %s", user, code, body)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("login response: %v", err)
	}
	return out.Token
}

// --- tests ---

func TestLoginFlow(t *testing.T) {
	ts, _, _ := testServer(t)

	cases := []struct {
		name string
		user string
		pass string
		want int
	}{{"wrong password", "admin", "nope", 401}, {"unknown admin", "ghost", "password1", 401}}
	for _, tc := range cases {
		if code, _ := call(t, ts, http.MethodPost, "/v1/login", "",
			`{"username":"`+tc.user+`","password":"`+tc.pass+`"}`); code != tc.want {
			t.Errorf("%s: login = %d, want %d", tc.name, code, tc.want)
		}
	}

	token := login(t, ts, "admin", "password1")
	if code, body := call(t, ts, http.MethodGet, "/v1/me", token, ""); code != 200 || !strings.Contains(body, "admin") {
		t.Errorf("me with token = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/me", "", ""); code != 401 {
		t.Error("me without token accepted")
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/me", "bogus-token", ""); code != 401 {
		t.Error("me with bogus token accepted")
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/logout", token, ""); code != 204 {
		t.Error("logout failed")
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/me", token, ""); code != 401 {
		t.Error("token still valid after logout")
	}
}

func TestUserCRUDAndVersionBump(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	if code, _ := call(t, ts, http.MethodPost, "/v1/users", token,
		`{"username":"alice","password":"short","groups":["netadmins"]}`); code != 400 {
		t.Fatalf("short password accepted: %d", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/users", token,
		`{"username":"bad name!","password":"longenough"}`); code != 400 {
		t.Fatalf("invalid username accepted: %d", code)
	}

	code, _ := call(t, ts, http.MethodPost, "/v1/users", token,
		`{"username":"alice","full_name":"Alice","password":"wonderland1","groups":["netadmins"]}`)
	if code != 201 {
		t.Fatalf("create = %d, want 201", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/users", token,
		`{"username":"alice","password":"other-password"}`); code != http.StatusConflict {
		t.Fatalf("duplicate local user = %d, want 409", code)
	}
	cfg, v1, _ := ms.LoadConfig(context.Background())
	if len(cfg.Users) != 1 || cfg.Users[0].Username != "alice" {
		t.Fatalf("store users = %+v", cfg.Users)
	}
	if !identity.Verify(cfg.Users[0].Hash, "wonderland1") {
		t.Fatal("stored hash does not verify")
	}

	// PUT without password keeps the hash.
	if code, _ := call(t, ts, http.MethodPut, "/v1/users/alice", token,
		`{"full_name":"Alice Chen","groups":["readers"],"disabled":false}`); code != 200 {
		t.Fatalf("update = %d", code)
	}
	cfg, _, _ = ms.LoadConfig(context.Background())
	if cfg.Users[0].FullName != "Alice Chen" || !identity.Verify(cfg.Users[0].Hash, "wonderland1") {
		t.Fatalf("update lost data: %+v", cfg.Users[0])
	}

	// PUT with password rotates the hash.
	if code, _ := call(t, ts, http.MethodPut, "/v1/users/alice", token,
		`{"full_name":"Alice Chen","groups":["readers"],"password":"newpassword1"}`); code != 200 {
		t.Fatalf("password update = %d", code)
	}
	cfg, v3, _ := ms.LoadConfig(context.Background())
	if !identity.Verify(cfg.Users[0].Hash, "newpassword1") {
		t.Fatal("rotated hash does not verify")
	}
	if v3 <= v1 {
		t.Fatalf("config version did not increase: %d -> %d", v1, v3)
	}
	// Hashes never appear in API output.
	if code, body := call(t, ts, http.MethodGet, "/v1/users", token, ""); code != 200 || strings.Contains(body, "argon2id") {
		t.Errorf("user list leaks hashes: %s", body)
	}

	if code, _ := call(t, ts, http.MethodDelete, "/v1/users/alice", token, ""); code != 204 {
		t.Error("delete failed")
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/users/alice", token, ""); code != 404 {
		t.Error("second delete not 404")
	}
	if code, _ := call(t, ts, http.MethodPut, "/v1/users/ghost", token, `{"full_name":"x"}`); code != 404 {
		t.Error("update of missing user not 404")
	}
}

func TestDeviceAndPolicyValidation(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	if code, _ := call(t, ts, http.MethodPost, "/v1/devices", token, `{"name":"missing-site","ip":"192.0.2.1"}`); code != 400 {
		t.Fatalf("create without site = %d", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices", token, `{"name":"sw1","ip":"10.0.0.999"}`); code != 400 {
		t.Fatalf("bad device ip accepted: %d", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices", token, `{"name":"sw1","site":"hq","ip":"10.1.0.0/16","groups":["branch"]}`); code != 201 {
		t.Fatalf("device create = %d", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/devices", token, `{"name":"sw1","site":"other","ip":"192.0.2.17","radius_secret":"replacement"}`); code != 409 {
		t.Fatalf("duplicate create = %d, want 409", code)
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/devices/nope", token, ""); code != 404 {
		t.Error("delete missing device not 404")
	}

	// Broken command regex rejected at write time.
	if code, body := call(t, ts, http.MethodPost, "/v1/policies", token,
		`{"name":"p1","priority":1,"enabled":true,"allow":true,`+
			`"match":{"user_groups":["g"]},"outputs":{"cmd_deny":["("]}}`); code != 400 {
		t.Fatalf("bad regex accepted: %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/policies", token,
		`{"name":"p1","priority":1,"enabled":true,"allow":true,`+
			`"match":{"user_groups":["g"]},"outputs":{"priv_lvl":15}}`); code != 201 {
		t.Fatal("policy create failed")
	}
	cfg, _, _ := ms.LoadConfig(context.Background())
	if len(cfg.Policies) != 1 || cfg.Policies[0].Outputs.PrivLvl == nil {
		t.Fatalf("policies = %+v", cfg.Policies)
	}
	// Path/body name mismatch rejected.
	if code, _ := call(t, ts, http.MethodPut, "/v1/policies/other", token,
		`{"name":"p1","priority":1,"enabled":true,"allow":true}`); code != 400 {
		t.Error("name mismatch accepted")
	}
}

func TestPolicyAccessLabels(t *testing.T) {
	ts, _, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	for _, tc := range []struct {
		protocol, kind string
		want           int
	}{
		{"tacacs", "vpn", 400}, {"radius", "vpn-ssl", 400}, {"radius", "bogus", 400}, {"radius", "test", 400},
		{"radius", "vpn", 201}, {"radius", "wireless", 201}, {"radius", "management", 201},
	} {
		p := model.Policy{Name: "access-" + tc.kind, Enabled: true, Allow: true, Match: model.Match{Protocol: tc.protocol}, Outputs: model.Outputs{AccessType: tc.kind}}
		b, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if code, body := call(t, ts, http.MethodPost, "/v1/policies", token, string(b)); code != tc.want {
			t.Fatalf("%v: %d %s", tc, code, body)
		}
	}
}

func TestSessionNeedsCurrentAccount(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	ms.mu.Lock()
	delete(ms.admins, "admin")
	ms.mu.Unlock()
	code, _ := call(t, ts, http.MethodGet, "/v1/me", token, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("session without a current account returned %d", code)
	}
}

// Device secrets are write-only: no response carries them, and an update
// that leaves them blank keeps the stored ones.
func TestAddressProtocolSelection(t *testing.T) {
	ts, _, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	write := func(method, path, body string, want int) string {
		t.Helper()
		code, resp := call(t, ts, method, path, token, body)
		if code != want {
			t.Fatalf("%s %s = %d, want %d", method, path, code, want)
		}
		return resp
	}
	write("POST", "/v1/devices", `{"name":"office","site":"hq","ip":"192.0.2.4","groups":["lab"]}`, 201)
	body := write("POST", "/v1/devices", `{"parent_device":"office","ip":"192.0.2.5","auth_protocols":["radius"],"radius_secret":"test-only","address_description":"  Wi-Fi  "}`, 201)
	var d deviceView
	if err := json.Unmarshal([]byte(body), &d); err != nil || d.AddressDescription != "Wi-Fi" || len(d.Groups) != 1 || d.Groups[0] != "lab" || d.Site != "hq" || d.ParentDevice != "office" || len(d.AuthProtocols) != 1 || d.AuthProtocols[0] != "radius" || strings.Contains(body, "test-only") {
		t.Fatal("incorrect address metadata or secret disclosure")
	}
	path := "/v1/devices/" + url.PathEscape(d.Name)
	for _, invalid := range []string{
		`"auth_protocols":[]`, `"auth_protocols":["unknown"]`, `"auth_protocols":["radius","radius"]`, `"auth_protocols":["tacacs"]`,
		`"address_description":"` + strings.Repeat("界", 257) + `"`, `"auth_protocols":["radius"],"radius_secret":"invalid\nsecret"`,
	} {
		write("PUT", path, `{"ip":"192.0.2.5",`+invalid+`}`, 400)
	}
	body = write("PUT", path, `{"ip":"192.0.2.5","auth_protocols":["tacacs"],"tacacs_key":"synthetic","address_description":"CLI","deploy":false}`, 200)
	if !strings.Contains(body, `"radius_secret_set":true`) || !strings.Contains(body, `"auth_protocols":["tacacs"]`) {
		t.Fatal("changing protocol failed to retain the stored key")
	}
	body = write("PUT", path, `{"ip":"192.0.2.5","auth_protocols":["radius","tacacs"]}`, 200)
	if !strings.Contains(body, `"address_description":"CLI"`) {
		t.Fatal("omitted description was lost")
	}
	write("PUT", path, `{"ip":"192.0.2.7"}`, 200)
	write("POST", "/v1/devices", `{"parent_device":"office","ip":"192.0.2.5","auth_protocols":["tacacs"],"tacacs_key":"new-address","deploy":false}`, 201)

}

func TestDeviceSecretsAreWriteOnly(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	for _, body := range []string{
		`{"name":"sw1","site":"hq","ip":"10.0.0.1/32","groups":["lab"],"vendor":"huawei","radius_secret":"radius-s3cret","tacacs_key":"tacacs-s3cret"}`,
		`{"name":"sw2","site":"hq","ip":"10.0.0.2/32"}`,
	} {
		if code, resp := call(t, ts, http.MethodPost, "/v1/devices", token, body); code != 201 {
			t.Fatalf("create = %d %s", code, resp)
		} else if strings.Contains(resp, "s3cret") {
			t.Errorf("create response leaks the secret: %s", resp)
		} else if !strings.Contains(resp, `"tacacs_key_set":true`) && strings.Contains(body, "tacacs_key") {
			t.Errorf("create response lacks the key flag: %s", resp)
		}
	}
	for _, path := range []string{"/v1/devices", "/v1/config"} {
		code, resp := call(t, ts, http.MethodGet, path, token, "")
		if code != http.StatusOK {
			t.Fatalf("%s = %d", path, code)
		}
		if strings.Contains(resp, "s3cret") || strings.Contains(resp, `"tacacs_key"`) || strings.Contains(resp, `"radius_secret"`) {
			t.Errorf("device list leaks secrets: %s", resp)
		}
		for _, want := range []string{`"name":"sw1"`, `"tacacs_key_set":true`, `"radius_secret_set":true`, `"vendor":"huawei"`, `"name":"sw2"`, `"tacacs_key_set":false`} {
			if !strings.Contains(resp, want) {
				t.Errorf("device list lacks %s: %s", want, resp)
			}
		}
	}

	// An edit that only moves the address keeps the keys and the vendor.
	body := `{"name":"sw1","ip":"10.0.0.11/32","groups":["lab"],"vendor":"huawei"}`
	if code, resp := call(t, ts, http.MethodPut, "/v1/devices/sw1", token, body); code != 200 {
		t.Fatalf("update = %d %s", code, resp)
	} else if strings.Contains(resp, "s3cret") || !strings.Contains(resp, `"tacacs_key_set":true`) {
		t.Errorf("update response = %s", resp)
	}
	ms.mu.Lock()
	stored := ms.cfg.Devices
	ms.mu.Unlock()
	var sw1 model.Device
	for _, d := range stored {
		if d.Name == "sw1" {
			sw1 = d
		}
	}
	if sw1.IP != "10.0.0.11/32" || sw1.TacacsKey != "tacacs-s3cret" || sw1.RadiusSecret != "radius-s3cret" || sw1.Vendor != "huawei" {
		t.Errorf("stored device after edit = %+v", sw1)
	}
}

// Built-in command sets are seeded for out-of-the-box use: they are
// read-only reference templates — neither edits nor deletes are accepted.
func TestBuiltinCommandSetNotDeletable(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	ms.mu.Lock()
	ms.cfg.CommandSets = append(ms.cfg.CommandSets,
		model.CommandSet{Name: "network-operator", DefaultAction: "deny", Entries: []model.CommandRule{{Action: "permit", Pattern: "show .*"}}, Builtin: true},
		model.CommandSet{Name: "my-own", DefaultAction: "deny", Entries: []model.CommandRule{{Action: "permit", Pattern: "show .*"}}})
	ms.mu.Unlock()

	if code, body := call(t, ts, http.MethodDelete, "/v1/command-sets/network-operator", token, ""); code != 400 || !strings.Contains(body, "read-only") {
		t.Errorf("builtin delete = %d %s, want 400 with a clear message", code, body)
	}
	// Editing a built-in set is refused.
	if code, body := call(t, ts, http.MethodPost, "/v1/command-sets", token,
		`{"name":"network-operator","default_action":"deny","entries":[{"action":"permit","pattern":"display .*"}]}`); code != 400 || !strings.Contains(body, "read-only") {
		t.Errorf("builtin edit = %d %s, want 400", code, body)
	}
	// A user-defined set with a colliding name is still writable.
	if code, _ := call(t, ts, http.MethodPost, "/v1/command-sets", token,
		`{"name":"my-own","default_action":"deny","entries":[{"action":"permit","pattern":"display .*"}]}`); code != 201 {
		t.Errorf("custom upsert = %d, want 201", code)
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/command-sets/my-own", token, ""); code != 204 {
		t.Errorf("custom delete = %d, want 204", code)
	}
}

func TestTacacsProfileLevelRange(t *testing.T) {
	ts, _, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	for _, test := range []struct {
		level  string
		status int
	}{{"0", 201}, {"15", 201}, {"-1", 400}, {"16", 400}} {
		code, body := call(t, ts, http.MethodPost, "/v1/tacacs-profiles", token, `{"name":"ios","priv_lvl":`+test.level+`}`)
		if code != test.status {
			t.Fatalf("level %s: HTTP %d %s", test.level, code, body)
		}
		if code == 201 {
			_, got := call(t, ts, http.MethodGet, "/v1/tacacs-profiles?authorization=1", token, "")
			if !strings.Contains(got, `"cisco":["priv-lvl=`+test.level+`"]`) {
				t.Errorf("saved level %s missing in Cisco reply", test.level)
			}
		}
	}
}

// Built-in shell profiles are read-only too.
func TestBuiltinTacacsProfileReadOnly(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	ms.mu.Lock()
	ro := 1
	ms.cfg.TacacsProfiles = append(ms.cfg.TacacsProfiles,
		model.TacacsProfile{Name: "readonly", PrivLvl: &ro, CommandSet: "network-operator", Builtin: true},
		model.TacacsProfile{Name: "my-profile"})
	ms.mu.Unlock()

	if code, body := call(t, ts, http.MethodDelete, "/v1/tacacs-profiles/readonly", token, ""); code != 400 || !strings.Contains(body, "read-only") {
		t.Errorf("builtin delete = %d %s, want 400", code, body)
	}
	if code, body := call(t, ts, http.MethodPost, "/v1/tacacs-profiles", token,
		`{"name":"readonly","description":"x","priv_lvl":15}`); code != 400 || !strings.Contains(body, "read-only") {
		t.Errorf("builtin edit = %d %s, want 400", code, body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/tacacs-profiles", token,
		`{"name":"my-profile","description":"mine","priv_lvl":5,"enable_password":"pw"}`); code != 201 {
		t.Errorf("custom upsert = %d, want 201", code)
	}
}

func TestAcctEndpoint(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	ms.acct = []model.AcctEvent{
		// The API groups an active-session update with session starts.
		{Kind: "update", Username: "alice", NAS: "10.0.0.9", RemAddr: "10.1.1.1"},
		{Kind: "stop", Username: "alice", NAS: "10.0.0.9", RemAddr: "10.1.1.1",
			Args: []string{"elapsed_time=5", "disc-cause=3"}},
		{Kind: "stop", Username: "bob", Cmd: "show clock", Args: []string{"priv-lvl=15"}},
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/acct?username=alice", token, ""); code != 200 {
		t.Fatalf("acct = %d", code)
	} else if !strings.Contains(body, `"event":"session-end"`) || !strings.Contains(body, `"event":"session-start"`) || strings.Contains(body, "bob") {
		t.Errorf("acct filter wrong: %s", body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/acct", token, ""); code != 200 || strings.Count(body, `"event":`) != 3 {
		t.Errorf("acct unfiltered = %d %s", code, body)
	} else {
		for _, want := range []string{`"device":"10.0.0.9"`, `"source":"10.1.1.1"`, `"elapsed":5`, `"cmd":"show clock"`, `"priv_lvl":15`, `"event":"command"`} {
			if !strings.Contains(body, want) {
				t.Errorf("acct view lacks %s: %s", want, body)
			}
		}
		if strings.Contains(body, `"kind"`) {
			t.Errorf("acct view leaks the wire kind: %s", body)
		}
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/acct?limit=0", token, ""); code != 400 {
		t.Error("limit=0 accepted")
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/acct?event=bogus", token, ""); code != 400 {
		t.Error("unknown event accepted")
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/acct?from=yesterday", token, ""); code != 400 {
		t.Error("non-RFC3339 from accepted")
	}
}

func TestExpiredSessionRejected(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	// Age the session behind the API's back.
	sum := sha256Sum(t, token)
	ms.mu.Lock()
	s := ms.sessions[string(sum)]
	s.ExpiresAt = time.Now().Add(-time.Minute)
	ms.sessions[string(sum)] = s
	ms.mu.Unlock()

	if code, _ := call(t, ts, http.MethodGet, "/v1/me", token, ""); code != 401 {
		t.Errorf("expired session accepted: %d", code)
	}
}

func TestAuditWrittenOnWrites(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	call(t, ts, http.MethodPost, "/v1/users", token, `{"username":"alice","password":"wonderland1"}`)
	found := false
	for _, a := range ms.audits {
		if a.Action == "user.create" && a.Username == "admin" {
			found = true
		}
	}
	if !found {
		t.Errorf("audit entries = %+v", ms.audits)
	}
}

func sha256Sum(t *testing.T, token string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// --- M4: notifier, sessions and unlock wiring ---

type memNotifier struct {
	mu       sync.Mutex
	versions []int64
}

func (m *memNotifier) NotifyConfigChanged(_ context.Context, version int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.versions = append(m.versions, version)
	return nil
}

func TestNotifierCalledAfterWrites(t *testing.T) {
	ts, _, api := testServer(t)
	n := &memNotifier{}
	api.Notifier = n
	token := login(t, ts, "admin", "password1")

	call(t, ts, http.MethodPost, "/v1/users", token, `{"username":"alice","password":"wonderland1"}`)
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.versions) != 1 || n.versions[0] != 2 { // 1 initial + 1 write
		t.Fatalf("notifier versions = %v, want [2]", n.versions)
	}
}

type fakeRegistry struct {
	mu   sync.Mutex
	list []session.Entry
}

func (f *fakeRegistry) List(context.Context) ([]session.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.list, nil
}

type fakeLimiter struct{ unlocked string }

func (f *fakeLimiter) Unlock(_ context.Context, key string) { f.unlocked = key }

func TestSessionsAndUnlockEndpoints(t *testing.T) {
	ts, _, api := testServer(t)
	api.Sessions = &fakeRegistry{list: []session.Entry{{Protocol: "tacacs", ID: "7", Username: "alice"}}}
	lim := &fakeLimiter{}
	api.Limiter = lim
	token := login(t, ts, "admin", "password1")

	code, body := call(t, ts, http.MethodGet, "/v1/sessions", token, "")
	if code != 200 || !strings.Contains(body, `"username":"alice"`) {
		t.Fatalf("sessions = %d %s", code, body)
	}
	code, body = call(t, ts, http.MethodDelete, "/v1/lockout/alice", token, "")
	if code != 200 || lim.unlocked != "alice" {
		t.Fatalf("unlock = %d %s unlocked=%q", code, body, lim.unlocked)
	}
}

func (m *memStore) UpsertRadiusProfile(_ context.Context, pr model.RadiusProfile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.RadiusProfiles {
		if m.cfg.RadiusProfiles[i].Name == pr.Name {
			m.cfg.RadiusProfiles[i] = pr
			m.version++
			return nil
		}
	}
	m.cfg.RadiusProfiles = append(m.cfg.RadiusProfiles, pr)
	m.version++
	return nil
}

func (m *memStore) DeleteRadiusProfile(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.RadiusProfiles {
		if m.cfg.RadiusProfiles[i].Name == name {
			m.cfg.RadiusProfiles = append(m.cfg.RadiusProfiles[:i], m.cfg.RadiusProfiles[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) UpsertTacacsProfile(_ context.Context, pr model.TacacsProfile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.TacacsProfiles {
		if m.cfg.TacacsProfiles[i].Name == pr.Name {
			m.cfg.TacacsProfiles[i] = pr
			m.version++
			return nil
		}
	}
	m.cfg.TacacsProfiles = append(m.cfg.TacacsProfiles, pr)
	m.version++
	return nil
}

func (m *memStore) DeleteTacacsProfile(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.TacacsProfiles {
		if m.cfg.TacacsProfiles[i].Name == name {
			m.cfg.TacacsProfiles = append(m.cfg.TacacsProfiles[:i], m.cfg.TacacsProfiles[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) UpsertEndpoint(_ context.Context, ep model.Endpoint) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Endpoints {
		if m.cfg.Endpoints[i].MAC == ep.MAC {
			m.cfg.Endpoints[i] = ep
			m.version++
			return nil
		}
	}
	m.cfg.Endpoints = append(m.cfg.Endpoints, ep)
	m.version++
	return nil
}

func (m *memStore) DeleteEndpoint(_ context.Context, mac string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.cfg.Endpoints {
		if m.cfg.Endpoints[i].MAC == mac {
			m.cfg.Endpoints = append(m.cfg.Endpoints[:i], m.cfg.Endpoints[i+1:]...)
			m.version++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *memStore) UpdateAdminPassword(_ context.Context, username, hash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a, ok := m.admins[username]; ok {
		a.Hash = hash
		m.admins[username] = a
		return nil
	}
	return store.ErrNotFound
}

func TestRBACWriteEnforcement(t *testing.T) {
	ts, ms, _ := testServer(t)
	// Downgrade the bootstrap admin to read-only auditor.
	a := ms.admins["admin"]
	a.Role = "auditor"
	ms.admins["admin"] = a
	token := login(t, ts, "admin", "password1")

	if code, _ := call(t, ts, http.MethodGet, "/v1/users", token, ""); code != 200 {
		t.Fatalf("auditor read = %d, want 200", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/users", token,
		`{"username":"bob","password":"longenough"}`); code != 403 {
		t.Fatalf("auditor write = %d, want 403", code)
	}
	if code, _ := call(t, ts, http.MethodDelete, "/v1/lockout/bob", token, ""); code != 403 {
		t.Fatalf("auditor unlock = %d, want 403", code)
	}
	for _, endpoint := range []string{"/v1/roles", "/v1/admin-roles", "/v1/admins", "/v1/settings/admin"} {
		if code, _ := call(t, ts, http.MethodGet, endpoint, token, ""); code != 403 {
			t.Fatalf("auditor read %s = %d, want 403", endpoint, code)
		}
	}
}

// TestUserTimeZone: a user's time zone is validated on save, stored and
// returned; a blank one clears it (back to inheriting the group's).
func TestUserTimeZone(t *testing.T) {
	ts, _, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	if code, body := call(t, ts, http.MethodPost, "/v1/users", token,
		`{"username":"zoe","password":"password1","groups":["ops"],"tz":" Asia/Shanghai "}`); code != 201 || !strings.Contains(body, `"tz":"Asia/Shanghai"`) {
		t.Fatalf("create = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodPut, "/v1/users/zoe", token,
		`{"full_name":"Zoe","groups":["ops"],"tz":"America/New_York"}`); code != 200 || !strings.Contains(body, `"tz":"America/New_York"`) {
		t.Fatalf("update = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodPut, "/v1/users/zoe", token,
		`{"full_name":"Zoe","groups":["ops"],"tz":"Mars/Olympus"}`); code != 400 {
		t.Errorf("unknown zone = %d %s, want 400", code, body)
	}
	if code, body := call(t, ts, http.MethodPut, "/v1/users/zoe", token,
		`{"full_name":"Zoe","groups":["ops"],"tz":""}`); code != 200 || strings.Contains(body, `"tz"`) {
		t.Errorf("clear = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/users", token, ""); code != 200 || strings.Contains(body, `"tz"`) {
		t.Errorf("after clearing, list still shows a zone: %d %s", code, body)
	}
}

// TestUserGroupTimeZone: a user group's time zone is validated on save and
// returned; editing an existing group goes through its own PUT path.
func TestUserGroupTimeZone(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")

	if code, body := call(t, ts, http.MethodPost, "/v1/groups/user", token,
		`{"name":"cn-ops","description":"d","tz":"Asia/Shanghai"}`); code != 200 || !strings.Contains(body, `"tz":"Asia/Shanghai"`) {
		t.Fatalf("create = %d %s", code, body)
	}
	// The editor edits an existing group by PUTting its path.
	if code, body := call(t, ts, http.MethodPut, "/v1/groups/user/cn-ops", token,
		`{"name":"cn-ops","description":"China ops","tz":"Asia/Hong_Kong"}`); code != 200 || !strings.Contains(body, `"tz":"Asia/Hong_Kong"`) {
		t.Fatalf("edit = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodPut, "/v1/groups/user/cn-ops", token, `{"name":"other","tz":"UTC"}`); code != 400 {
		t.Errorf("body/path name mismatch = %d, want 400", code)
	}
	ms.mu.Lock()
	saved := ms.groups["user"]["cn-ops"]
	ms.mu.Unlock()
	if saved.TZ != "Asia/Hong_Kong" || saved.Description != "China ops" {
		t.Errorf("stored group = %+v", saved)
	}
	for _, tc := range []struct{ path, body string }{
		{"/v1/groups/user", `{"name":"us-ops","tz":"Mars/Olympus"}`},
		{"/v1/groups/device", `{"name":"core","tz":"Asia/Shanghai"}`},
	} {
		if code, _ := call(t, ts, http.MethodPost, tc.path, token, tc.body); code != 400 {
			t.Errorf("POST %s %s = %d, want 400", tc.path, tc.body, code)
		}
	}
}

// TestPolicyTestUserZone: the tester resolves the user's zone the way the
// engine does — the user's own, else their group's — and user_tz overrides
// it, including "" for a user without a zone.
func TestPolicyTestUserZone(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	one := 1
	ms.mu.Lock()
	ms.cfg.Users = append(ms.cfg.Users,
		model.User{Username: "zoe", Groups: []string{"ops"}, TZ: "Asia/Shanghai"},
		model.User{Username: "yan", Groups: []string{"ops"}},
	)
	ms.cfg.UserGroups = []model.UserGroup{{Name: "ops", TZ: "America/New_York"}}
	ms.cfg.Policies = append(ms.cfg.Policies, model.Policy{
		Name: "hours", Priority: 5, Enabled: true, Allow: true,
		Match: model.Match{UserGroups: []string{"ops"}, Protocol: "tacacs", Time: &model.TimeWindow{
			Start: "00:00", End: "23:59", TZ: model.TimeZoneUser,
		}},
		Outputs: model.Outputs{PrivLvl: &one},
	})
	ms.mu.Unlock()

	test := func(body string) (int, string) {
		return call(t, ts, http.MethodPost, "/v1/policies/test", token, body)
	}
	for _, user := range []string{"zoe", "yan"} {
		if code, body := test(`{"username":"` + user + `","protocol":"tacacs"}`); code != 200 ||
			!matched(body) {
			t.Errorf("%s resolved from configuration = %d %s, want the hours policy to match", user, code, body)
		}
	}
	// A user outside every configured group has no zone unless one is given.
	if code, body := test(`{"username":"ghost","protocol":"tacacs","user_groups":["ops"]}`); code != 200 ||
		!matched(body) {
		t.Errorf("zone from the supplied groups = %d %s, want the hours policy to match", code, body)
	}
	if code, body := test(`{"username":"ghost","protocol":"tacacs","user_groups":["ops"],"user_tz":""}`); code != 200 ||
		matched(body) || !strings.Contains(body, "用户未设置时区") {
		t.Errorf("user without a zone = %d %s, want no match and the missing-zone reason", code, body)
	}
	if code, _ := test(`{"username":"zoe","protocol":"tacacs","user_tz":"Mars/Olympus"}`); code != 400 {
		t.Errorf("unknown user_tz accepted, want 400")
	}
}

// matched reports whether a tester response granted access through the
// "hours" policy; the evaluation chain names every policy it looked at, so
// the policy name alone says nothing.
func matched(body string) bool {
	return strings.Contains(body, `"allowed":true`) && strings.Contains(body, `"policy":"hours"`)
}

// historyStore adds the latest-change lookup to the in-memory store.
type historyStore struct {
	*memStore
	change store.ConfigChange
}

func (h *historyStore) LastConfigChange(context.Context) (store.ConfigChange, error) {
	return h.change, nil
}

// TestReferencedObjectNotDeletable: an object a policy applies cannot be
// deleted. The engine would skip that policy while it still shows as
// enabled, so the reference has to go first; once it has, deleting works.
func TestReferencedObjectNotDeletable(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	ms.mu.Lock()
	ms.cfg.TacacsProfiles = append(ms.cfg.TacacsProfiles,
		model.TacacsProfile{Name: "ops", CommandSet: "ops-cmds"})
	ms.cfg.CommandSets = append(ms.cfg.CommandSets, model.CommandSet{Name: "ops-cmds"})
	ms.cfg.RadiusProfiles = append(ms.cfg.RadiusProfiles, model.RadiusProfile{Name: "wifi"})
	ms.cfg.TimeRanges = append(ms.cfg.TimeRanges,
		model.TimeRange{Name: "hours", Start: "09:00", End: "17:00"},
		model.TimeRange{Name: "alt-hours", Start: "09:00", End: "17:00"})
	ms.cfg.Policies = append(ms.cfg.Policies,
		model.Policy{Name: "via-profile", Enabled: true, Outputs: model.Outputs{TacacsProfileRef: "ops"}},
		model.Policy{Name: "direct", Enabled: true, Outputs: model.Outputs{CommandSet: "ops-cmds", RadiusProfileRef: "wifi"}},
		model.Policy{Name: "timed", Enabled: true, Match: model.Match{TimeRangeRef: "hours"}},
		// The range is named only by one of the policy's numbered rules.
		model.Policy{Name: "timed-alt", Enabled: true, Match: model.Match{Rules: []model.Condition{{Field: "time_range", Values: []string{"alt-hours"}}}}},
	)
	ms.mu.Unlock()

	for _, tc := range []struct{ path, by string }{
		{"/v1/tacacs-profiles/ops", "via-profile"},
		{"/v1/command-sets/ops-cmds", "via-profile, direct"}, // through the profile, and directly
		{"/v1/radius-profiles/wifi", "direct"},
		{"/v1/time-ranges/hours", "timed"},
		{"/v1/time-ranges/alt-hours", "timed-alt"},
	} {
		code, body := call(t, ts, http.MethodDelete, tc.path, token, "")
		if code != 400 || !strings.Contains(body, "still applied by policy") {
			t.Errorf("DELETE %s = %d %s, want 400 naming the policies", tc.path, code, body)
		}
		for _, name := range strings.Split(tc.by, ", ") {
			// The message is JSON, so its quotes arrive escaped.
			if !strings.Contains(body, `\"`+name+`\"`) {
				t.Errorf("DELETE %s: %s does not name %s", tc.path, body, name)
			}
		}
	}
	ms.mu.Lock()
	ms.cfg.Policies = nil
	ms.mu.Unlock()
	for _, path := range []string{"/v1/tacacs-profiles/ops", "/v1/command-sets/ops-cmds", "/v1/radius-profiles/wifi", "/v1/time-ranges/hours", "/v1/time-ranges/alt-hours"} {
		if code, body := call(t, ts, http.MethodDelete, path, token, ""); code != http.StatusNoContent {
			t.Errorf("DELETE %s once no policy applies it = %d %s, want 204", path, code, body)
		}
	}
}

// TestConfigSummary: the summary names each rule the engine skips and why,
// leaves healthy policies out, and carries the latest change.
func TestConfigSummary(t *testing.T) {
	ms := newMemStore(t)
	hist := &historyStore{memStore: ms, change: store.ConfigChange{
		Version: 7, At: time.Date(2026, 11, 24, 5, 11, 19, 0, time.UTC), Changelog: "user group delete: tzprobe-grp",
	}}
	api := NewServer(hist, time.Hour, nil)
	ts := httptest.NewServer(api.Handler())
	t.Cleanup(ts.Close)
	token := login(t, ts, "admin", "password1")

	ms.mu.Lock()
	ms.cfg.Policies = []model.Policy{
		{Name: "fine", Enabled: true, Allow: true, Match: model.Match{Protocol: "tacacs"}},
		{Name: "broken", Enabled: true, Allow: true, Outputs: model.Outputs{TacacsProfileRef: "gone"}},
	}
	ms.mu.Unlock()

	code, body := call(t, ts, http.MethodGet, "/v1/config/summary", token, "")
	if code != 200 {
		t.Fatalf("summary = %d %s", code, body)
	}
	for _, want := range []string{
		`"changed_at":"2026-11-24T05:11:19Z"`, `"changelog":"user group delete: tzprobe-grp"`,
		"broken", "unknown tacacs_profile",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("summary lacks %s: %s", want, body)
		}
	}
	if strings.Contains(body, "fine") {
		t.Errorf("a healthy policy reported as an issue: %s", body)
	}

	// Without a store that records changes the summary still answers.
	ts2, _, _ := testServer(t)
	if code, _ := call(t, ts2, http.MethodGet, "/v1/config/summary", login(t, ts2, "admin", "password1"), ""); code != 200 {
		t.Errorf("summary without change history = %d, want 200", code)
	}
}

func TestFortiAccountingSource(t *testing.T) {
	for _, test := range []struct{ event, rem, detail, want string }{
		{"session-start", "", "Administrator alice logged in successfully from https(192.0.2.1)", "192.0.2.1"},
		{"session-end", "", "Administrator alice logged out from ssh(2001:db8::1)", "2001:db8::1"},
		{"session-start", "192.0.2.2", "Administrator alice logged in successfully from https(192.0.2.1)", "192.0.2.2"},
		{"session-start", "", "Administrator alice logged in successfully from jsconsole", ""},
		{"config-change", "", "Edit system.interface dmz", ""},
		{"command", "", "Administrator alice logged in successfully from https(192.0.2.1)", ""},
	} {
		e := model.AcctEvent{EventType: test.event, RemAddr: test.rem, Detail: test.detail}
		if got := acctSource(e); got != test.want {
			t.Errorf("%s %q: got %q, want %q", test.event, test.detail, got, test.want)
		}
	}
}

func TestManagementRolePrecedence(t *testing.T) {
	cfg := adminAuthSettings{DefaultRole: "super_admin", GroupRoles: map[string]string{"read": "auditor", "operate": "operator"}, UserRoles: map[string]string{"direct": "auditor"}}
	for _, tc := range []struct {
		user   string
		groups []string
		role   string
	}{
		{"direct", []string{"operate"}, "auditor"},
		{"mapped", []string{"read"}, "auditor"},
		{"many", []string{"read", "operate"}, "operator"},
		{"external", []string{"unknown"}, "super_admin"},
	} {
		if got, _ := cfg.roleFor(tc.user, tc.groups); got != tc.role {
			t.Errorf("role for %s = %q, want %q", tc.user, got, tc.role)
		}
	}
	cfg.DefaultRole = ""
	if got, _ := cfg.roleFor("none", nil); got != "" {
		t.Fatalf("unassigned role = %q", got)
	}
}
