package store

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/spool"
)

func TestPGDHCPHistoricalAccountingAddress(t *testing.T) {
	p, ctx := distTestStore(t)
	const site, node, scope, mac, nas = "history", "history-node", "wifi", "02:01:02:03:04:05", "198.51.100.1"
	now := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	if err := p.UpsertSite(ctx, Site{Name: site}); err != nil {
		t.Fatal(err)
	}
	if err := p.CreateNode(ctx, Node{ID: node, Site: site, Services: []string{"radius"}}, "enroll", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := p.EnrollNode(ctx, node, "enroll", "token", []string{"radius"}, "v"); err != nil {
		t.Fatal(err)
	}
	net := model.DHCPNetwork{ID: scope, Name: scope, Mode: "server", Interface: "eth0", CIDR: "192.0.2.0/24", NASIPs: []string{nas}, PrimaryNode: node, PoolStart: "192.0.2.10", PoolEnd: "192.0.2.19", LeaseSeconds: 3600}
	cfg, err := p.SaveSiteDHCP(ctx, site, model.DHCPConfig{Networks: []model.DHCPNetwork{net}})
	if err != nil {
		t.Fatal(err)
	}
	obs := model.DHCPObservation{Network: scope, Generation: cfg.Networks[0].Generation, Source: "server", MAC: mac, ObservedAt: now, Confidence: "unknown", LastAccountingIP: "192.0.2.99", LastAccountingAt: now}
	raw, _ := json.Marshal(obs)
	if _, err = p.IngestNodeEvents(ctx, node, site, spool.KindDHCPObservation, []NodeEvent{{Seq: 1, Event: raw}}); err != nil {
		t.Fatal(err)
	}
	acct := func(s, client, source, ip string, delta time.Duration) {
		t.Helper()
		err := p.WriteAcctRadius(ctx, []model.RadiusAcctEvent{{Time: now.Add(delta), Node: node, Site: s, Endpoint: &model.RadiusEndpointInfo{MAC: client}, NASIP: source, Status: "stop", FramedIP: ip}})
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(ip string, at time.Time) {
		t.Helper()
		page, err := p.DHCPObservations(ctx, site, scope, "", 10, 0)
		if err != nil || len(page.Observations) != 1 {
			t.Fatalf("observation lookup %+v %v", page, err)
		}
		got := page.Observations[0]
		if got.IP != "" || got.AssignedIP != "" || got.LastAccountingIP != ip || !got.LastAccountingAt.Equal(at) {
			t.Fatalf("unexpected observation evidence %+v", got)
		}
	}
	acct("other", mac, nas, "192.0.2.12", 0)
	acct(site, "02:00:00:00:00:02", nas, "192.0.2.13", 0)
	acct(site, mac, "198.51.100.2", "192.0.2.14", 0)
	acct(site, mac, nas, "192.0.2.15", -11*time.Minute)
	acct(site, mac, nas, "192.0.2.255", 0)
	acct(site, mac, nas, "192.0.2.0", 0)
	acct(site, mac, nas, "not-an-ip", 0)
	acct(site, mac, nas, "192.0.2.999", 0)
	acct(site, mac, nas, "203.0.113.5", -time.Second)
	check("", time.Time{})
	acct(site, mac, nas, "192.0.2.10", time.Second)
	acct(site, mac, nas, "192.0.2.10", 4*time.Second)
	check("192.0.2.10", now.Add(4*time.Second))
	acct(site, mac, nas, "192.0.2.11", 5*time.Second)
	check("", time.Time{})
}

func TestPGDHCPAuthoritativeLeases(t *testing.T) {
	p, ctx := distTestStore(t)
	const site, node, scope, mac, ip = "branch", "n1", "office", "02:01:02:03:04:05", "192.0.2.10"
	if err := p.UpsertSite(ctx, Site{Name: site}); err != nil {
		t.Fatal(err)
	}
	n := Node{ID: node, Site: site, Services: []string{"radius"}}
	if err := p.CreateNode(ctx, n, "enroll", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := p.EnrollNode(ctx, node, "enroll", "token", n.Services, "v"); err != nil {
		t.Fatal(err)
	}
	net := model.DHCPNetwork{ID: scope, Name: scope, Mode: "server", Interface: "eth0", CIDR: "192.0.2.0/24", PrimaryNode: node, PoolStart: "192.0.2.10", PoolEnd: "192.0.2.19", LeaseSeconds: 3600}
	cfg, err := p.SaveSiteDHCP(ctx, site, model.DHCPConfig{Networks: []model.DHCPNetwork{net}})
	if err != nil {
		t.Fatal(err)
	}
	page := func() DHCPLeasePage {
		t.Helper()
		r, e := p.SiteDHCPLeases(ctx, site, scope, 50, 0)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	if r := page(); r.State != "unavailable" || r.Allocated != nil || r.Capacity != 10 {
		t.Fatalf("missing reporter %+v", r)
	}
	now := time.Now().UTC().Truncate(time.Second)
	gen := cfg.Networks[0].Generation
	obs := model.DHCPObservation{MAC: mac, Source: "server", ObservedAt: now, Network: scope, Generation: gen, Confidence: "unknown", AssignedIP: "192.0.2.77"}
	ingest := func(kind string, event any) {
		t.Helper()
		raw, _ := json.Marshal(event)
		if _, e := p.IngestNodeEvents(ctx, node, site, kind, []NodeEvent{{Seq: 1, Event: raw}}); e != nil {
			t.Fatal(e)
		}
	}
	ingest(spool.KindDHCPObservation, obs)
	ingest(spool.KindRadiusAcct, model.RadiusAcctEvent{Time: now, Status: "start", NASIP: "192.0.2.1", SessionID: "s1", Endpoint: &model.RadiusEndpointInfo{MAC: mac}, FramedIP: ip})
	check := func(want string) {
		t.Helper()
		r, e := p.DHCPObservations(ctx, site, scope, "", 10, 0)
		if e != nil || len(r.Observations) != 1 || r.Observations[0].AssignedIP != want || r.Observations[0].IP != "" {
			t.Fatalf("discovery %+v %v", r, e)
		}
		v, e := p.RadiusSiteSessions(ctx)
		if e != nil || len(v) != 1 || (v[0].Endpoint.DHCP != nil) != (want != "") {
			t.Fatalf("unexpected correlation %+v %v", v, e)
		}
	}
	check("")
	leases := map[string]model.DHCPLease{ip: {MAC: mac, Expires: now.Add(time.Hour)}, "192.0.2.11": {Expires: now.Add(time.Hour), Declined: true}, "192.0.2.15": {Expires: now.Add(time.Hour)}}
	hb := func(at time.Time, generation int64, truncated bool) {
		t.Helper()
		err := p.NodeHeartbeat(ctx, node, NodeStatus{ServiceStatus: map[string]ServiceStatus{"dhcp": {State: "running", Reporting: true, Revision: cfg.Revision}}, DHCPLeases: &model.DHCPLeaseSnapshot{Sampled: at, Truncated: truncated, Scopes: map[string]model.DHCPLeaseScope{scope: {Generation: generation, Leases: leases}}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	hb(now, gen, false)
	check(ip)
	if r := page(); r.State != "ready" || *r.Available != 7 || *r.Allocated != 2 || *r.Declined != 1 || len(r.Leases) != 2 || r.Leases[0].IP != ip {
		t.Fatalf("bad scope detail %+v", r)
	}
	leases["192.0.2.15"] = model.DHCPLease{MAC: mac, Expires: now.Add(time.Hour)}
	hb(now, gen, false)
	check("")
	hb(now.Add(-3*time.Minute), gen, false)
	check("")
	if r := page(); r.State != "unavailable" {
		t.Fatal(r)
	}
	hb(now, gen+1, false)
	check("")
	if r := page(); r.State != "unavailable" {
		t.Fatal(r)
	}
	leases = nil
	hb(now, gen, true)
	if r := page(); r.State != "truncated" || r.Available != nil {
		t.Fatal(r)
	}
	hb(now, gen, false)
	check("")
	if r := page(); r.State != "ready" || *r.Allocated != 0 || *r.Available != 10 {
		t.Fatal(r)
	}
}

func TestDHCPLeasePoolPeerDisagreement(t *testing.T) {
	now := time.Now().UTC()
	const address = "192.0.2.12"
	first, last := netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.19")
	a := leaseSample{Sampled: now, Leases: map[string]model.DHCPLease{address: {MAC: "02:01:02:03:04:05", Expires: now.Add(time.Hour)}}}
	for _, other := range []leaseSample{
		{Sampled: now, Leases: map[string]model.DHCPLease{}},
		{Sampled: now, Leases: map[string]model.DHCPLease{address: {MAC: "02:01:02:03:04:06", Expires: now.Add(time.Hour)}}},
		{Sampled: now, Leases: map[string]model.DHCPLease{address: {MAC: "02:01:02:03:04:05", Expires: now.Add(-time.Second)}}},
	} {
		page := DHCPLeasePage{Capacity: 10}
		page.fill([]leaseSample{a, other}, first, last, now, 10, 0)
		if page.State != "conflict" || page.Available != nil || len(page.Leases) != 0 {
			t.Fatalf("inconsistent peer: %+v", page)
		}
	}
}
