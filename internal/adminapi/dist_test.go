package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

func TestDirectGatewaySelectionInNodeConfiguration(t *testing.T) {
	cfg := model.Config{
		Portal: &model.PortalSettings{GatewayEnabled: true, Password: true, GatewayDevices: []string{"west"}},
		Devices: []model.Device{
			{Name: "west", Groups: []string{"guest-access"}},
			{Name: "east", Groups: []string{"guest-access", "halocta-portal-gateway"}},
		},
		Policies: []model.Policy{{Match: model.Match{
			Rules: []model.Condition{{Field: "device_groups", Values: []string{"halocta-portal-gateway-2"}}},
		}}},
	}
	node := portalGatewayConfigForNode(cfg)
	legacy := *node.Portal
	legacy.GatewayDevices = nil
	if err := legacy.Validate(); err != nil {
		t.Fatalf("legacy node cannot load gateway options: %v", err)
	}
	if legacy.GatewayGroup == "halocta-portal-gateway-2" ||
		!slices.Contains(node.Devices[0].Groups, legacy.GatewayGroup) ||
		slices.Contains(node.Devices[1].Groups, legacy.GatewayGroup) {
		t.Fatal("the snapshot group must match only the selected gateway")
	}
	if cfg.Portal.GatewayGroup != "" || len(cfg.Devices[0].Groups) != 1 {
		t.Fatal("building the node snapshot must preserve inventory and saved settings")
	}
}

// enrolledNode registers a node under a site and trades its enrollment
// token in; it answers with the node token.
func enrolledNode(t *testing.T, ts *httptest.Server, admin, id, site string) string {
	t.Helper()
	_, body := call(t, ts, http.MethodPost, "/v1/nodes", admin, `{"id":"`+id+`","site":"`+site+`"}`)
	var created struct {
		EnrollToken string `json:"enroll_token"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.EnrollToken == "" {
		t.Fatalf("create node answered %s", body)
	}
	_, body = call(t, ts, http.MethodPost, "/v1/node/enroll", "",
		`{"enroll_token":"`+created.EnrollToken+`","services":["tacacs"],"version":"1.0.0"}`)
	var enrolled struct {
		NodeToken string `json:"node_token"`
	}
	if err := json.Unmarshal([]byte(body), &enrolled); err != nil || enrolled.NodeToken == "" {
		t.Fatalf("enroll answered %s", body)
	}
	return enrolled.NodeToken
}

// distMem is the in-memory store with the distributed-deployment methods:
// sites, nodes with their credential hashes, and forwarded events.
type distMem struct {
	*memStore
	managementSite string
	sites          map[string]store.Site
	nodes          map[string]*distMemNode
	acked          map[string]int64 // "node/kind" → newest sequence acknowledged
	filed          map[string]int   // "node/kind" → events filed
}

type distMemNode struct {
	store.Node
	enrollHash, tokenHash string
	enrollExpires         time.Time
}

func newDistServer(t *testing.T) (*httptest.Server, *distMem) {
	t.Helper()
	d := &distMem{
		memStore: newMemStore(t),
		sites:    map[string]store.Site{},
		nodes:    map[string]*distMemNode{},
		acked:    map[string]int64{},
		filed:    map[string]int{},
	}
	ts := httptest.NewServer(NewServer(d, time.Hour, nil).Handler())
	t.Cleanup(ts.Close)
	return ts, d
}

func (m *distMem) ManagementSite(context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.managementSite, nil
}
func (m *distMem) SetManagementSite(_ context.Context, site, expected string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if expected != m.managementSite && site != m.managementSite {
		return store.ErrManagementSiteChanged
	}
	if _, ok := m.sites[site]; site != "" && !ok {
		return store.ErrNotFound
	}
	m.managementSite = site
	return nil
}
func (m *distMem) ListSites(context.Context) ([]store.Site, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.Site
	for _, s := range m.sites {
		out = append(out, s)
	}
	return out, nil
}

func (m *distMem) UpsertSite(_ context.Context, s store.Site) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sites[s.Name] = s
	m.version++
	return nil
}

func (m *distMem) DeleteSite(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sites[name]; !ok {
		return store.ErrNotFound
	}
	delete(m.sites, name)
	if m.managementSite == name {
		m.managementSite = ""
	}
	for id, n := range m.nodes {
		if n.Site == name {
			delete(m.nodes, id)
		}
	}
	return nil
}

func (m *distMem) CreateNode(_ context.Context, n store.Node, enrollHash string, expires time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[n.ID]; ok {
		return errors.New("node exists")
	}
	if _, ok := m.sites[n.Site]; !ok {
		return errors.New("no such site")
	}
	m.nodes[n.ID] = &distMemNode{Node: n, enrollHash: enrollHash, enrollExpires: expires, tokenHash: ""}
	return nil
}

func (m *distMem) ListNodes(context.Context) ([]store.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.Node
	for _, n := range m.nodes {
		v := n.Node
		v.Enrolled, v.Pending = n.tokenHash != "", n.enrollHash != ""
		out = append(out, v)
	}
	return out, nil
}

func (m *distMem) DeleteNode(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.nodes[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.nodes, id)
	return nil
}

func (m *distMem) SetNodeDisabled(_ context.Context, id string, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[id]
	if !ok {
		return store.ErrNotFound
	}
	n.Disabled = disabled
	return nil
}

func (m *distMem) NodeByEnroll(_ context.Context, hash string) (store.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.nodes {
		if n.enrollHash == hash && !n.Disabled && n.enrollExpires.After(time.Now()) {
			return n.Node, nil
		}
	}
	return store.Node{}, store.ErrNotFound
}

func (m *distMem) NodeByToken(_ context.Context, hash string) (store.Node, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, n := range m.nodes {
		if n.tokenHash != "" && n.tokenHash == hash && !n.Disabled {
			return n.Node, nil
		}
	}
	return store.Node{}, store.ErrNotFound
}

func (m *distMem) EnrollNode(_ context.Context, id, enrollHash, tokenHash string, services []string, version string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[id]
	if !ok || n.enrollHash != enrollHash || n.Disabled {
		return store.ErrNotFound
	}
	n.tokenHash, n.enrollHash, n.Services, n.Version = tokenHash, "", services, version
	return nil
}

func (m *distMem) NodeHeartbeat(_ context.Context, id string, st store.NodeStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, ok := m.nodes[id]
	if !ok {
		return store.ErrNotFound
	}
	n.ConfigVersion, n.Version = st.ConfigVersion, st.Version
	raw, _ := json.Marshal(st)
	n.Status = raw
	return nil
}

func (m *distMem) IngestNodeEvents(_ context.Context, node, _, kind string, events []store.NodeEvent) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := node + "/" + kind
	acked := m.acked[key]
	fresh := 0
	for i, ev := range events {
		if i > 0 && ev.Seq <= events[i-1].Seq {
			return acked, store.ErrEventGap
		}
		if ev.Seq <= acked {
			continue
		}
		if ev.Seq != acked+int64(fresh)+1 {
			return acked, store.ErrEventGap
		}
		fresh++
	}
	m.filed[key] += fresh
	if last := events[len(events)-1].Seq; last > acked {
		m.acked[key] = last
		acked = last
	}
	return acked, nil
}

func (m *distMem) ResyncNodeEvents(_ context.Context, node, kind string, next int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.acked[node+"/"+kind] = next - 1
	return nil
}

func eventSeqs(seqs ...int64) string {
	events := make([]store.NodeEvent, len(seqs))
	for i, s := range seqs {
		events[i] = store.NodeEvent{Seq: s, Event: json.RawMessage(`{"username":"kim","result":"success"}`)}
	}
	raw, _ := json.Marshal(map[string]any{"kind": "authn", "events": events})
	return string(raw)
}

// TestNodeLifecycle: a site and its node are created on the management
// node; the node trades its enrollment token for a node token once; from
// then on it fetches the configuration, reports a heartbeat and forwards
// events until it is revoked.
func TestNodeLifecycle(t *testing.T) {
	ts, d := newDistServer(t)
	token := login(t, ts, "admin", "password1")

	if code, body := call(t, ts, http.MethodPost, "/v1/sites", token, `{"name":"site-a","description":"Shanghai"}`); code != 201 {
		t.Fatalf("create site = %d %s", code, body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/sites", token, `{"name":"Bad Name"}`); code != 400 {
		t.Errorf("a site name with a space and a capital = %d, want 400", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/nodes", token, `{"id":"n1","site":"no-such-site"}`); code != 400 {
		t.Errorf("a node in a site that does not exist = %d, want 400", code)
	}

	// The enrollment token is handed out once, when the node is created.
	code, body := call(t, ts, http.MethodPost, "/v1/nodes", token,
		`{"id":"n1","name":"tacacs-1","site":"site-a","services":["tacacs","radius","bogus"]}`)
	if code != 201 {
		t.Fatalf("create node = %d %s", code, body)
	}
	var created struct {
		NodeID      string    `json:"node_id"`
		EnrollToken string    `json:"enroll_token"`
		EnrollUntil time.Time `json:"enroll_expires"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil || created.EnrollToken == "" {
		t.Fatalf("create node answered %s", body)
	}
	if created.EnrollUntil.Before(time.Now()) {
		t.Errorf("the enrollment token already expired: %s", created.EnrollUntil)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/nodes", token, `{"id":"n1","site":"site-a"}`); code != 400 {
		t.Errorf("creating the node twice = %d, want 400", code)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/nodes", token, ""); code != 200 ||
		!strings.Contains(body, `"pending":true`) || strings.Contains(body, `"enrolled":true`) {
		t.Errorf("node before enrolling = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/sites", token, ""); code != 200 || !strings.Contains(body, `"nodes":1`) {
		t.Errorf("sites = %d %s", code, body)
	}

	// Nothing a node does is open before it is enrolled.
	if code, _ := call(t, ts, http.MethodGet, "/v1/node/config", "", ""); code != 401 {
		t.Errorf("config without a token = %d, want 401", code)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/node/enroll", "", `{"enroll_token":"wrong"}`); code != 401 {
		t.Errorf("enrolling with a wrong token = %d, want 401", code)
	}
	enroll := `{"enroll_token":"` + created.EnrollToken + `","services":["tacacs","radius"],"version":"1.0.0"}`
	code, body = call(t, ts, http.MethodPost, "/v1/node/enroll", "", enroll)
	if code != 200 {
		t.Fatalf("enroll = %d %s", code, body)
	}
	var enrolled struct {
		NodeToken string `json:"node_token"`
		Site      string `json:"site"`
	}
	if err := json.Unmarshal([]byte(body), &enrolled); err != nil || enrolled.NodeToken == "" || enrolled.Site != "site-a" {
		t.Fatalf("enroll answered %s", body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/node/enroll", "", enroll); code != 401 {
		t.Errorf("enrolling a second time with the same token = %d, want 401", code)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/nodes", token, ""); code != 200 ||
		!strings.Contains(body, `"enrolled":true`) || !strings.Contains(body, `"pending":false`) ||
		strings.Contains(body, enrolled.NodeToken) || strings.Contains(body, created.EnrollToken) {
		t.Errorf("node after enrolling (no token may show) = %d %s", code, body)
	}

	// An enrolled node fetches the configuration.
	node := enrolled.NodeToken
	code, body = call(t, ts, http.MethodGet, "/v1/node/config", node, "")
	if code != 200 || !strings.Contains(body, `"changed":true`) || !strings.Contains(body, `"site":"site-a"`) ||
		!strings.Contains(body, `"users":`) {
		t.Fatalf("first config fetch = %d %s", code, body[:min(len(body), 300)])
	}
	var snap struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal([]byte(body), &snap); err != nil {
		t.Fatal(err)
	}
	held := fmt.Sprintf("/v1/node/config?version=%d&wait=0", snap.Version)
	if code, body := call(t, ts, http.MethodGet, held, node, ""); code != 200 || !strings.Contains(body, `"changed":false`) {
		t.Errorf("asked for a change of a version already held, immediately = %d %s, want changed:false", code, body)
	}
	// ...and is woken by a change while it waits.
	type answer struct {
		code int
		body string
	}
	got := make(chan answer, 1)
	go func() {
		c, b := call(t, ts, http.MethodGet, fmt.Sprintf("/v1/node/config?version=%d&wait=8", snap.Version), node, "")
		got <- answer{c, b}
	}()
	select {
	case a := <-got:
		t.Fatalf("the long poll answered before any change: %d %s", a.code, a.body)
	case <-time.After(300 * time.Millisecond):
	}
	if code, body := call(t, ts, http.MethodPost, "/v1/time-ranges", token, `{"name":"hours","start":"09:00","end":"17:00"}`); code != 201 {
		t.Fatalf("a configuration change = %d %s", code, body)
	}
	select {
	case a := <-got:
		if a.code != 200 || !strings.Contains(a.body, `"changed":true`) {
			t.Errorf("the long poll after a change = %d %s", a.code, a.body[:min(len(a.body), 200)])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the long poll was not woken by the change")
	}
	// With the version it now holds, a long poll that times out says
	// nothing changed — and names the version, so the node's next poll
	// starts from it.
	current := mustGet(t, ts, "/v1/node/config?wait=0", node)
	var now struct {
		Version int64 `json:"version"`
	}
	if err := json.Unmarshal([]byte(current), &now); err != nil || now.Version <= snap.Version {
		t.Fatalf("after the change the node holds version %d, was %d (%s)", now.Version, snap.Version, current)
	}
	if code, body := call(t, ts, http.MethodGet, fmt.Sprintf("/v1/node/config?version=%d&wait=0.3", now.Version), node, ""); code != 200 || !strings.Contains(body, `"changed":false`) {
		t.Errorf("a long poll that times out = %d %s", code, body)
	}

	// Heartbeat.
	if code, body := call(t, ts, http.MethodPost, "/v1/node/heartbeat", node,
		`{"config_version":1,"snapshot_age_s":4,"version":"1.0.0","queue":{"authn":12},"disk_used_pct":7,"service_status":{"radius":{"portal":{"origin":"https://guest.site-a.test:8443","gateway_enabled":true,"gateways":[{"id":"west","url":"http://192.0.2.1:8812/"}]}}}}`); code != 200 ||
		!strings.Contains(body, `"config_version":`) {
		t.Errorf("heartbeat = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/nodes", token, ""); code != 200 ||
		!strings.Contains(body, `"queue":{"authn":12}`) || !strings.Contains(body, `"disk_used_pct":7`) ||
		!strings.Contains(body, `"origin":"https://guest.site-a.test:8443"`) || !strings.Contains(body, `"url":"http://192.0.2.1:8812/"`) {
		t.Errorf("the heartbeat's report shows in the node list = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodPost, "/v1/node/heartbeat", node,
		`{"service_status":{"radius":{"portal":{"origin":"https://user:secret@guest.site-a.test"}}}}`); code != 200 {
		t.Fatalf("invalid Portal metadata must not stop the heartbeat = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/nodes", token, ""); code != 200 || strings.Contains(body, `"portal":`) {
		t.Fatalf("unsafe Portal metadata remains in the node list = %d %s", code, body)
	}

	// Nodes without inventory omit it. A capable node may report an empty list,
	// for example if its namespace has only a loopback interface.
	for _, inventory := range []string{`[]`, `[{"name":"uplink","up":true,"ipv4":["192.0.2.25/24"],"vlan":24},{"name":"span","up":false}]`} {
		if code, body := call(t, ts, http.MethodPost, "/v1/node/heartbeat", node, `{"network_interfaces":`+inventory+`}`); code != 200 {
			t.Fatalf("interface heartbeat = %d %s", code, body)
		}
		if code, body := call(t, ts, http.MethodGet, "/v1/nodes", token, ""); code != 200 || !strings.Contains(body, `"network_interfaces":`+inventory) {
			t.Fatalf("listed interfaces = %d %s", code, body)
		}
	}
	for _, inventory := range []string{
		`[{"name":"../eth0"}]`, `[{"name":"eth0"},{"name":"eth0"}]`,
		`[{"name":"eth0","ipv4":["invalid"]}]`, `[{"name":"eth0","vlan":5000}]`,
	} {
		if code, _ := call(t, ts, http.MethodPost, "/v1/node/heartbeat", node, `{"network_interfaces":`+inventory+`}`); code != 400 {
			t.Fatalf("invalid inventory %s = %d", inventory, code)
		}
	}

	// Events: filed once however often resent; a gap is refused with the
	// number to continue from.
	if code, body := call(t, ts, http.MethodPost, "/v1/node/events", node, eventSeqs(1, 2, 3)); code != 200 || !strings.Contains(body, `"acked":3`) {
		t.Fatalf("events 1-3 = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodPost, "/v1/node/events", node, eventSeqs(1, 2, 3)); code != 200 || !strings.Contains(body, `"acked":3`) {
		t.Errorf("events 1-3 resent = %d %s, want acked 3", code, body)
	}
	if n := d.filed["n1/authn"]; n != 3 {
		t.Errorf("resent events were filed twice: %d, want 3", n)
	}
	if code, body := call(t, ts, http.MethodPost, "/v1/node/events", node, eventSeqs(7)); code != 409 ||
		!strings.Contains(body, `"gap":true`) || !strings.Contains(body, `"acked":3`) {
		t.Fatalf("events with a gap = %d %s, want 409 with acked 3", code, body)
	}
	if code, _ := call(t, ts, http.MethodPost, "/v1/node/events", node, `{"kind":"bogus","events":[]}`); code != 400 {
		t.Error("an unknown kind is accepted")
	}
	// An administrator accepts the gap; the node goes on from 7.
	if code, body := call(t, ts, http.MethodPost, "/v1/nodes/n1/resync?kind=authn", token, `{"next":7}`); code != 200 {
		t.Fatalf("resync = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodPost, "/v1/node/events", node, eventSeqs(7, 8)); code != 200 || !strings.Contains(body, `"acked":8`) {
		t.Errorf("events after the resync = %d %s, want acked 8", code, body)
	}

	// Revoking closes every node endpoint; enabling opens them again.
	if code, body := call(t, ts, http.MethodPut, "/v1/nodes/n1/disabled", token, `{"disabled":true}`); code != 200 {
		t.Fatalf("revoke = %d %s", code, body)
	}
	for _, probe := range [][3]string{
		{http.MethodGet, "/v1/node/config", ""},
		{http.MethodPost, "/v1/node/heartbeat", `{}`},
		{http.MethodPost, "/v1/node/events", eventSeqs(9)},
	} {
		if code, _ := call(t, ts, probe[0], probe[1], node, probe[2]); code != 401 {
			t.Errorf("%s %s by a revoked node = %d, want 401", probe[0], probe[1], code)
		}
	}
	call(t, ts, http.MethodPut, "/v1/nodes/n1/disabled", token, `{"disabled":false}`)
	if code, _ := call(t, ts, http.MethodGet, "/v1/node/config", node, ""); code != 200 {
		t.Errorf("after enabling again = %d, want 200", code)
	}

	// Only an administrator changes sites and nodes.
	d.mu.Lock()
	d.admins["admin"] = AdminAccount{Username: "admin", Role: "auditor"}
	d.mu.Unlock()
	if code, _ := call(t, ts, http.MethodPost, "/v1/sites", token, `{"name":"site-b"}`); code != 403 {
		t.Errorf("an auditor creating a site = %d, want 403", code)
	}
	if code, _ := call(t, ts, http.MethodGet, "/v1/sites", token, ""); code != 200 {
		t.Errorf("an auditor reading the sites = %d, want 200", code)
	}
}

func mustGet(t *testing.T, ts *httptest.Server, path, token string) string {
	t.Helper()
	code, body := call(t, ts, http.MethodGet, path, token, "")
	if code != 200 {
		t.Fatalf("GET %s = %d %s", path, code, body)
	}
	return body
}

// TestNodeAlerts: a node that stopped reporting, one that cannot forward
// its events, and a filling disk are named in the alert feed — each with
// what it is about, so the interface can word it. A node that was never
// enrolled, or is revoked, is not expected to report.
func TestNodeAlerts(t *testing.T) {
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	seen := func(d time.Duration) *time.Time {
		at := now.Add(-d)
		return &at
	}
	status := func(s string) json.RawMessage { return json.RawMessage(s) }
	nodes := []store.Node{
		{ID: "fine", Name: "tacacs-1", Site: "a", Enrolled: true, LastSeen: seen(10 * time.Second)},
		{ID: "away", Site: "a", Enrolled: true, LastSeen: seen(9 * time.Minute)},
		{ID: "stuck", Name: "tacacs-2", Site: "b", Enrolled: true, LastSeen: seen(5 * time.Second), Status: status(
			`{"disk_used_pct":91,"details":{"gaps":{"authz":{"acked":40,"next":61},"acct":{"acked":7,"next":3}}}}`)},
		{ID: "revoked", Site: "b", Enrolled: true, Disabled: true, LastSeen: seen(time.Hour), Status: status(`{"disk_used_pct":99}`)},
		{ID: "unused", Site: "b", Pending: true},
		{ID: "tight", Site: "c", Enrolled: true, LastSeen: seen(time.Second), Status: status(`{"disk_used_pct":96}`)},
		{ID: "roomy", Site: "c", Enrolled: true, LastSeen: seen(time.Second), Status: status(`{"disk_used_pct":69}`)},
		// Its TACACS+ service is not answering, and one source is down.
		{ID: "broken", Site: "c", Enrolled: true, LastSeen: seen(time.Second), Status: status(
			`{"service_status":{"tacacs":{"reporting":false,"reported_s_ago":10,"sources":[` +
				`{"name":"ad","state":"down","consecutive_failures":3},{"name":"backup","state":"ok"}]}}}`)},
		// Services that answer, a source being probed: nothing to raise.
		{ID: "fine-too", Site: "c", Enrolled: true, LastSeen: seen(time.Second), Status: status(
			`{"service_status":{"tacacs":{"reporting":true,"reported_s_ago":3,"sources":[{"name":"ad","state":"probing"}]}}}`)},
	}
	alerts := nodeAlertsOf(nodes, now)
	var got []string
	for _, a := range alerts {
		got = append(got, fmt.Sprintf("%s %s %s pct=%d min=%d %s %d..%d lost=%d src=%s fail=%d",
			a.Severity, a.Code, a.Node, a.Pct, a.Minutes, a.Kind, a.Acked, a.Next, a.Lost, a.Source, a.Failures))
	}
	want := []string{
		"warning node.offline away pct=0 min=9  0..0 lost=0 src= fail=0",
		"warning node.disk stuck pct=91 min=0  0..0 lost=0 src= fail=0",
		"warning node.gap stuck pct=0 min=0 acct 7..3 lost=0 src= fail=0",
		"warning node.gap stuck pct=0 min=0 authz 40..61 lost=20 src= fail=0",
		"critical node.disk tight pct=96 min=0  0..0 lost=0 src= fail=0",
		"critical node.service_down broken pct=0 min=0 tacacs 0..0 lost=0 src= fail=0",
		"warning node.source_down broken pct=0 min=0  0..0 lost=0 src=ad fail=3",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("alerts =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	for _, a := range alerts {
		if a.Category != "node" || a.Message == "" || a.Site == "" {
			t.Errorf("alert %+v lacks its category, site or message", a)
		}
	}

	// The feed carries them once a node has reported its state.
	ts, _ := newDistServer(t)
	admin := login(t, ts, "admin", "password1")
	if code, body := call(t, ts, http.MethodPost, "/v1/sites", admin, `{"name":"site-a"}`); code != 201 {
		t.Fatalf("create site = %d %s", code, body)
	}
	node := enrolledNode(t, ts, admin, "n1", "site-a")
	if code, body := call(t, ts, http.MethodPost, "/v1/node/heartbeat", node,
		`{"config_version":1,"disk_used_pct":90,"details":{"gaps":{"authn":{"acked":0,"next":5}}}}`); code != 200 {
		t.Fatalf("heartbeat = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/alerts", admin, ""); code != 200 ||
		!strings.Contains(body, `"code":"node.disk"`) || !strings.Contains(body, `"code":"node.gap"`) ||
		!strings.Contains(body, `"lost":4`) || !strings.Contains(body, `"node":"n1"`) ||
		!strings.Contains(body, `"pct":90`) {
		t.Errorf("alerts = %d %s", code, body)
	}
}

// TestSiteSettings: a site's settings reach its nodes with the snapshot,
// as they were saved. There is no key among them — a key is each device's
// own (docs/design.md, section 3.3) — and the key a site was once given is
// no setting any more: it is refused, and one an earlier build stored is
// dropped.
func TestSiteSettings(t *testing.T) {
	ts, d := newDistServer(t)
	admin := login(t, ts, "admin", "password1")
	save := func(body string) (int, string) {
		return call(t, ts, http.MethodPost, "/v1/sites", admin, body)
	}
	if code, _ := save(`{"name":"site-a","settings":{"nope":1}}`); code != 400 {
		t.Errorf("an unknown setting = %d, want 400", code)
	}
	if code, body := save(`{"name":"site-a","settings":{"tacacs_key":"k1"}}`); code != 400 || !strings.Contains(body, "unknown site setting") {
		t.Errorf("a key for the site = %d %s, want 400", code, body)
	}
	// What an earlier build left behind goes on the next save.
	if code, _ := save(`{"name":"site-a","settings":{"identity":{"chain":["local"]}}}`); code != 201 {
		t.Fatalf("create = %d", code)
	}
	sites, err := d.ListSites(context.Background())
	if err != nil || len(sites) != 1 {
		t.Fatalf("sites = %v %v", sites, err)
	}
	sites[0].Settings = json.RawMessage(`{"tacacs_key":"k1","identity":{"chain":["local"]}}`)
	if err := d.UpsertSite(context.Background(), sites[0]); err != nil {
		t.Fatal(err)
	}
	if code, body := save(`{"name":"site-a","description":"edited"}`); code != 201 ||
		!strings.Contains(body, `"description":"edited"`) || strings.Contains(body, "tacacs_key") ||
		!strings.Contains(body, `"chain":["local"]`) {
		t.Errorf("a save drops the stored key and keeps the rest = %d %s", code, body)
	}
	// The description is edited from a form; a save that sends none does
	// not wipe it.
	if code, body := save(`{"name":"site-a","settings":{"identity":{"chain":["local"],"budget_ms":2500}}}`); code != 201 ||
		!strings.Contains(body, `"description":"edited"`) || !strings.Contains(body, `"budget_ms":2500`) {
		t.Errorf("a save that sends no description = %d %s", code, body)
	}
	node := enrolledNode(t, ts, admin, "n1", "site-a")
	code, body := call(t, ts, http.MethodGet, "/v1/node/config?wait=0", node, "")
	if code != 200 || !strings.Contains(body, `"settings":{"identity":{"chain":["local"],"budget_ms":2500}}`) ||
		!strings.Contains(body, `"node":"n1"`) || !strings.Contains(body, `"site":"site-a"`) {
		t.Errorf("node config = %d %s", code, body)
	}

	// Clearing takes: the stored settings no longer hold it. A save that
	// leaves a site with no settings must not be mistaken for one that
	// changes nothing.
	if code, body := save(`{"name":"site-a","settings":{"identity":null}}`); code != 201 ||
		!strings.Contains(body, `"settings":{}`) {
		t.Errorf("cleared = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/sites", admin, ""); code != 200 || strings.Contains(body, "identity") {
		t.Errorf("after clearing, list = %d %s", code, body)
	}
	if code, body := call(t, ts, http.MethodGet, "/v1/node/config?wait=0", node, ""); code != 200 ||
		strings.Contains(body, `"identity"`) || !strings.Contains(body, `"settings":{}`) {
		t.Errorf("after clearing, the node is sent = %d %s", code, body)
	}

	// The site's source chain names sources that exist.
	d.cfg.IdentitySources = []model.IdentitySource{{Name: "ad-a", Type: "ad"}, {Name: "ad-b", Type: "ad"}}
	for _, bad := range []string{
		`{"identity":{"chain":["ad-nope"]}}`,
		`{"identity":{"chain":["ad-a","ad-a"]}}`,
		`{"identity":{"chain":[""]}}`,
		`{"identity":{"budget_ms":99999}}`,
		`{"identity":"ad-a"}`,
	} {
		if code, _ := save(`{"name":"site-a","settings":` + bad + `}`); code != 400 {
			t.Errorf("settings %s = %d, want 400", bad, code)
		}
	}
	if code, body := save(`{"name":"site-a","settings":{"identity":{"chain":["ad-b","local"],"budget_ms":2000}}}`); code != 201 ||
		!strings.Contains(body, `"chain":["ad-b","local"]`) {
		t.Fatalf("a chain of existing sources = %d %s", code, body)
	}
	// It is the node's to see, whole; and the node is sent only what its
	// chain uses.
	if code, body := call(t, ts, http.MethodGet, "/v1/node/config?wait=0", node, ""); code != 200 ||
		!strings.Contains(body, `"identity":{"chain":["ad-b","local"],"budget_ms":2000}`) ||
		strings.Contains(body, `"name":"ad-a"`) || !strings.Contains(body, `"name":"ad-b"`) {
		t.Errorf("node config = %d %s", code, body)
	}
	// A site that never had settings answers an empty object, in the same
	// shape as any other.
	if code, body := save(`{"name":"site-b"}`); code != 201 || !strings.Contains(body, `"settings":{}`) {
		t.Errorf("a site without settings = %d %s", code, body)
	}
}

// TestConfigForSite: a node gets its site's settings; its site's chain of
// sources when it has one — and only those; and each source with its
// servers in the order this site tries them, its own first and another
// site's last (docs/design-distributed.md, sections 5.1 and 6.4). The
// configuration it was made from is left as it was.
func TestConfigForSite(t *testing.T) {
	cfg := model.Config{
		MFAProtocols: model.MFAProtocols{"radius": model.MFARequired, "tacacs": model.MFAOff},
		IdentitySources: []model.IdentitySource{
			{Name: "ad-corp", Type: "ad", URL: "ldap://hq:389", BindDN: "cn=svc", BindPassword: "hq-pw", BaseDN: "dc=hq",
				Servers: []model.IdentityServer{
					{Name: "dc-bj", URL: "ldap://bj:389", Site: "site-bj"},
					{Name: "dc-sh", URL: "ldap://sh:389", Site: "site-sh"},
				}},
			{Name: "ldap-other", Type: "ldap", URL: "ldap://other:389", BindPassword: "other-pw"},
		},
		IdentitySequences: []model.IdentitySequence{{Name: "default", Sources: []string{"ad-corp"}}},
		IdentityDefault:   "default",
	}
	sources := func(c model.Config) (names []string) {
		for _, s := range c.IdentitySources {
			names = append(names, s.Name)
		}
		return names
	}
	dcSH := model.IdentityServer{Name: "dc-sh", URL: "ldap://sh:389", Site: "site-sh"}
	dcBJ := model.IdentityServer{Name: "dc-bj", URL: "ldap://bj:389", Site: "site-bj"}
	hq := model.IdentityServer{Name: "ad-corp", URL: "ldap://hq:389"}

	out := configForSite(cfg, "site-sh", json.RawMessage(`{"identity":{"chain":["ad-corp","local"],"budget_ms":1500}}`))
	for _, site := range []string{"site-sh", "site-bj"} {
		delivered := configForSite(cfg, site, nil)
		if delivered.MFAProtocols.Effective("radius", "") != model.MFARequired || delivered.MFAProtocols.Effective("tacacs", "") != model.MFAOff {
			t.Fatalf("site %s lost MFA settings: %v", site, delivered.MFAProtocols)
		}
	}

	if out.Site == nil || out.Site.Identity == nil || len(out.Site.Identity.Chain) != 2 || out.Site.Identity.BudgetMS != 1500 {
		t.Errorf("site settings = %+v", out.Site)
	}
	if names := sources(out); len(names) != 1 || names[0] != "ad-corp" {
		t.Errorf("a site with a chain gets %v, want only ad-corp", names)
	}
	src := out.IdentitySources[0]
	// Its own controller, then the source's own address, then the other
	// site's — the same account for all of them: it is one domain.
	if want := []model.IdentityServer{dcSH, hq, dcBJ}; !reflect.DeepEqual(src.Servers, want) || src.URL != "ldap://sh:389" {
		t.Errorf("the source as site-sh reaches it = %q %+v, want %q %+v", src.URL, src.Servers, want[0].URL, want)
	}
	if src.BindDN != "cn=svc" || src.BindPassword != "hq-pw" || src.BaseDN != "dc=hq" {
		t.Errorf("the source's account was changed: %+v", src)
	}
	if len(out.IdentitySequences) != 0 || out.IdentityDefault != "" {
		t.Errorf("the sequence every node shares is still there: %+v %q", out.IdentitySequences, out.IdentityDefault)
	}

	// A site without a chain of its own gets every source, each as this
	// site reaches it.
	out = configForSite(cfg, "site-bj", json.RawMessage(`{}`))
	if names := sources(out); len(names) != 2 {
		t.Errorf("a site without a chain gets %v, want both sources", names)
	}
	if src := out.IdentitySources[0]; !reflect.DeepEqual(src.Servers, []model.IdentityServer{dcBJ, hq, dcSH}) || src.URL != "ldap://bj:389" {
		t.Errorf("ad-corp as site-bj reaches it = %q %+v", src.URL, src.Servers)
	}
	if src := out.IdentitySources[1]; !reflect.DeepEqual(src.Servers, []model.IdentityServer{{Name: "ldap-other", URL: "ldap://other:389"}}) {
		t.Errorf("a source with one address = %+v", src.Servers)
	}
	if len(out.IdentitySequences) != 1 {
		t.Errorf("a site without a chain lost the shared sequence: %+v", out.IdentitySequences)
	}
	if out.Site == nil || out.Site.Identity != nil {
		t.Errorf("site settings = %+v, want no chain", out.Site)
	}

	// The configuration itself is left as it was.
	if len(cfg.IdentitySources[0].Servers) != 2 || cfg.IdentitySources[0].URL != "ldap://hq:389" || cfg.Site != nil {
		t.Errorf("the configuration was changed in place: %+v %+v", cfg.IdentitySources[0], cfg.Site)
	}
}

func TestSiteRadiusDomainsRoundTrip(t *testing.T) {
	cfg := model.Config{IdentitySources: []model.IdentitySource{
		{Name: "east", Type: "ad"}, {Name: "west", Type: "ad"}, {Name: "generic", Type: "ldap"},
	}}
	const routes = `{"radius_domains":[{"realm":"east.test","domain":"EAST","join":"east","source":"east"},{"realm":"west.test","domain":"WEST","join":"west","source":"west","default":true}]}`
	settings, err := mergeSettings(nil, json.RawMessage(routes), &cfg)
	if err != nil {
		t.Fatal(err)
	}
	site := configForSite(cfg, "lab", settings)
	if len(site.Site.RadiusDomains) != 2 || !site.Site.RadiusDomains[1].Default {
		t.Fatal("domain route lost in node snapshot")
	}
	if _, err = mergeSettings(settings, json.RawMessage(`{"identity":{"chain":["local","east"]}}`), &cfg); err == nil {
		t.Fatal("removed an active route from this site's chain")
	}
	if _, err = mergeSettings(settings, json.RawMessage(`{"radius_domains":[{"realm":"x.test","domain":"X","join":"x","source":"generic"}]}`), &cfg); err == nil {
		t.Fatal("accepted a generic LDAP source as AD")
	}
	settings, err = mergeSettings(settings, json.RawMessage(`{"radius_domains":null}`), &cfg)
	if err != nil || len(configForSite(cfg, "lab", settings).Site.RadiusDomains) != 0 {
		t.Fatal("could not remove domain routes", err)
	}
}
