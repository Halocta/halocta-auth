package store

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/spool"
)

func TestPGDHCPOptionsUpgradeAndDelivery(t *testing.T) {
	db, ctx := distTestStore(t)
	const site = "option-site"
	if err := db.UpsertSite(ctx, Site{Name: site}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"first", "second"} {
		node := Node{ID: id, Site: site, Services: []string{"radius"}}
		if err := db.CreateNode(ctx, node, id, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := db.EnrollNode(ctx, id, id, id+"-token", node.Services, "1"); err != nil {
			t.Fatal(err)
		}
	}
	capability := func(id string, compatible bool) {
		t.Helper()
		err := db.NodeHeartbeat(ctx, id, NodeStatus{ServiceStatus: map[string]ServiceStatus{"dhcp": {Reporting: true, State: "disabled", SubnetOptions: compatible}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	scope := model.DHCPNetwork{ID: "lan", Name: "Lab", Mode: "server", Interface: "eth0", PrimaryNode: "first", StandbyNode: "second", PrimaryIP: "192.0.2.2", StandbyIP: "192.0.2.3", CIDR: "192.0.2.0/24", PoolStart: "192.0.2.20", PoolEnd: "192.0.2.40", LeaseSeconds: 300}
	save := func(rev int64) (model.DHCPConfig, error) {
		return db.SaveSiteDHCP(ctx, site, model.DHCPConfig{Revision: rev, Networks: []model.DHCPNetwork{scope}})
	}
	cfg, err := save(0)
	if err != nil || cfg.Revision != 1 {
		t.Fatalf("legacy scope: rev %d, %v", cfg.Revision, err)
	}
	scope.StandbyInterface = scope.Interface
	scope.Options = []model.DHCPOption{}
	cfg, err = save(1)
	if err != nil || cfg.Revision != 1 {
		t.Fatalf("explicit defaults changed legacy scope: rev %d, %v", cfg.Revision, err)
	}
	capability("first", true)
	scope.Options = []model.DHCPOption{{Code: 150, Type: "ipv4-address-list", Value: "192.0.2.7"}, {Code: 15, Type: "string", Value: "lab.example"}}
	if _, err = save(1); !errors.Is(err, ErrDHCPOptionsNode) {
		t.Fatalf("accepted old standby: %v", err)
	}
	capability("second", true)
	cfg, err = save(1)
	if err != nil || cfg.Revision != 2 {
		t.Fatalf("enable options: rev %d, %v", cfg.Revision, err)
	}
	for _, id := range []string{"first", "second"} {
		got, e := db.NodeDHCP(ctx, id, id+"-token")
		if e != nil || len(got.Networks) != 1 || !slices.Equal(got.Networks[0].Options, cfg.Networks[0].Options) {
			t.Fatalf("options delivery for %s: %v", id, e)
		}
	}
	capability("first", false)
	slices.Reverse(scope.Options)
	cfg, err = save(2)
	if err != nil || cfg.Revision != 2 {
		t.Fatalf("idempotent options save: rev %d, %v", cfg.Revision, err)
	}
	scope.Options = nil
	cfg, err = save(2)
	if err != nil || cfg.Revision != 3 {
		t.Fatalf("remove options: rev %d, %v", cfg.Revision, err)
	}
	scope.Mode, scope.PausedMode = "disabled", "server"
	cfg, err = save(3)
	if err != nil || cfg.Revision != 4 {
		t.Fatalf("pause server: rev %d, %v", cfg.Revision, err)
	}
	persisted, err := db.SiteDHCP(ctx, site)
	if err != nil || len(persisted.Networks) != 1 || persisted.Networks[0].PausedMode != "server" {
		t.Fatalf("paused purpose lost: %v", err)
	}
}

func TestPGDHCPAssignmentAndObservations(t *testing.T) {
	p, ctx := distTestStore(t)
	for _, site := range []string{"branch", "other"} {
		if err := p.UpsertSite(ctx, Site{Name: site}); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []Node{{ID: "primary", Site: "branch"}, {ID: "standby", Site: "branch"}, {ID: "collector", Site: "branch"}, {ID: "remote", Site: "other"}} {
		n.Services = []string{"radius"}
		if err := p.CreateNode(ctx, n, n.ID, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if err := p.EnrollNode(ctx, n.ID, n.ID, n.ID+"-token", n.Services, "1"); err != nil {
			t.Fatal(err)
		}
	}
	want := model.DHCPNetwork{ID: "staff", Name: "Staff", Mode: "server", Interface: "eth1", StandbyInterface: "enp1s0.10", VLAN: 10, CIDR: "10.20.0.0/24", PrimaryNode: "primary", StandbyNode: "standby", PrimaryIP: "10.20.0.2", StandbyIP: "10.20.0.3", PoolStart: "10.20.0.100", PoolEnd: "10.20.0.200", LeaseSeconds: 3600, NASIPs: []string{"192.0.2.1"}}
	active := model.DHCPConfig{Networks: []model.DHCPNetwork{want}}
	wrong := want
	wrong.PrimaryNode = "remote"
	if _, err := p.SaveSiteDHCP(ctx, "branch", model.DHCPConfig{Networks: []model.DHCPNetwork{wrong}}); !errors.Is(err, ErrDHCPNode) {
		t.Fatalf("accepted cross-site assignment: %v", err)
	}
	cfg, err := p.SaveSiteDHCP(ctx, "branch", active)
	if err != nil || cfg.Revision != 1 {
		t.Fatalf("initial config %+v %v", cfg, err)
	}
	if _, err = p.SaveSiteDHCP(ctx, "branch", active); !errors.Is(err, ErrDHCPRevision) {
		t.Fatalf("stale version accepted: %v", err)
	}
	saved, err := p.SiteDHCP(ctx, "branch")
	if err != nil || saved.Networks[0].HAKey != "" || saved.Networks[0].StandbyInterface != want.StandbyInterface {
		t.Fatalf("invalid admin configuration: %v", err)
	}
	key := ""
	for _, id := range []string{"primary", "standby", "collector", "remote"} {
		c, err := p.NodeDHCP(ctx, id, id+"-token")
		if err != nil {
			t.Fatal(err)
		}
		if id == "remote" || id == "collector" {
			if len(c.Networks) != 0 {
				t.Fatalf("assignment leaked to %s", id)
			}
			continue
		}
		if len(c.Networks) != 1 || len(c.Networks[0].HAKey) < 32 || (key != "" && key != c.Networks[0].HAKey) {
			t.Fatalf("invalid HA delivery to %s", id)
		}
		expectedInterface := "eth1"
		if id == "standby" {
			expectedInterface = "enp1s0.10"
		}
		if c.Networks[0].Interface != expectedInterface || c.Networks[0].StandbyInterface != "" {
			t.Fatalf("incorrect local interface for %s: %q", id, c.Networks[0].Interface)
		}
		key = c.Networks[0].HAKey
	}
	moved := want
	moved.StandbyInterface = "enp2s0.10"
	if _, e := p.SaveSiteDHCP(ctx, "branch", model.DHCPConfig{Revision: cfg.Revision, Networks: []model.DHCPNetwork{moved}}); !errors.Is(e, ErrDHCPHandoff) {
		t.Fatalf("changing active standby interface without handoff: %v", e)
	}
	if _, err = p.NodeDHCP(ctx, "primary", "remote-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("accepted wrong token %v", err)
	}
	if err = p.DeleteNode(ctx, "standby"); !errors.Is(err, ErrDHCPAssigned) {
		t.Fatalf("deleted active node %v", err)
	}
	if err = p.ImportConfig(ctx, model.Config{}); err != nil {
		t.Fatal(err)
	}
	restored, err := p.NodeDHCP(ctx, "standby", "standby-token")
	if err != nil || len(restored.Networks) != 1 || restored.Networks[0].HAKey != key {
		t.Fatalf("authentication import changed DHCP: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second).Add(-5 * time.Minute)
	e := model.DHCPObservation{Network: want.ID, Generation: cfg.Networks[0].Generation, Source: "server", VLAN: 10, MAC: "02:01:02:03:04:05", Hostname: "client-a", ObservedAt: now, IP: "10.20.0.120", Confidence: "inferred", OSFamily: "Windows", Evidence: "vendor-class"}
	ingest := func(n, site string, seq int64, k string, event any) {
		t.Helper()
		raw, err := json.Marshal(event)
		if err != nil {
			t.Fatal(err)
		}
		ack, err := p.IngestNodeEvents(ctx, n, site, k, []NodeEvent{{Seq: seq, Event: raw}})
		if err != nil || ack != seq {
			t.Fatalf("post %s %d %d %v", n, seq, ack, err)
		}
	}
	for _, id := range []string{"primary", "primary", "standby", "collector", "remote"} {
		site := "branch"
		if id == "remote" {
			site = "other"
		}
		ingest(id, site, 1, spool.KindDHCPObservation, e)
	}
	if results, err := p.DHCPObservations(ctx, "other", "", "", 50, 0); err != nil || results.Total != 0 {
		t.Fatalf("cross-site leak %+v %v", results, err)
	}
	results, err := p.DHCPObservations(ctx, "branch", want.ID, "CLIENT-A", 50, 0)
	if err != nil || results.Total != 1 || len(results.Observations) != 1 || results.Observations[0].Node != "primary" || !results.Observations[0].FirstSeen.Equal(now) {
		t.Fatalf("unexpected profile %+v %v", results, err)
	}
	renew := e
	renew.ObservedAt = now.Add(time.Minute)
	renew.Confidence, renew.OSFamily, renew.Evidence = "unknown", "", ""
	ingest("primary", "branch", 2, spool.KindDHCPObservation, renew)
	results, err = p.DHCPObservations(ctx, "branch", want.ID, "CLIENT-A", 50, 0)
	if err != nil || len(results.Observations) != 1 || results.Observations[0].OSFamily != "Windows" || !results.Observations[0].FingerprintAt.Equal(now) || !results.Observations[0].ObservedAt.Equal(renew.ObservedAt) {
		t.Fatalf("renew lost sampled fingerprint %+v %v", results, err)
	}
	// RADIUS only joins verified DHCP data by site, MAC and network evidence.
	a := model.RadiusAcctEvent{Time: now, Status: "start", NASIP: "192.0.2.1", SessionID: "s1", Endpoint: &model.RadiusEndpointInfo{MAC: e.MAC}, FramedIP: e.IP}
	ingest("primary", "branch", 1, spool.KindRadiusAcct, a)
	ingest("remote", "other", 1, spool.KindRadiusAcct, a)
	a.SessionID = "s2"
	a.NASIP = "192.0.2.2"
	ingest("primary", "branch", 2, spool.KindRadiusAcct, a)
	sessions, err := p.RadiusSiteSessions(ctx)
	if err != nil || len(sessions) != 3 {
		t.Fatalf("sessions %+v %v", sessions, err)
	}
	for _, s := range sessions {
		match := s.Site == "branch" && s.AccountingID == "s1"
		if (s.Endpoint.DHCP != nil) != match {
			t.Fatalf("session match %s/%s", s.Site, s.AccountingID)
		}
	}
	renew.ObservedAt = renew.ObservedAt.Add(time.Minute)
	renew.Hostname = "new-device"
	ingest("primary", "branch", 3, spool.KindDHCPObservation, renew)
	results, err = p.DHCPObservations(ctx, "branch", want.ID, "", 50, 0)
	if err != nil || len(results.Observations) != 1 || results.Observations[0].Confidence != "unknown" {
		t.Fatalf("conflicting client inherited fingerprint %+v %v", results, err)
	}
	// Simulate a profile saved before this Apple option sequence was recognized.
	renew.Hostname = "renamed-client"
	renew.ParameterList = []int{1, 121, 3, 6, 15, 108, 114, 119, 162, 252}
	if _, err = p.pool.Exec(ctx, `UPDATE site_dhcp_observations SET observation=$1 WHERE site='branch' AND network=$2 AND mac=$3`, renew, want.ID, renew.MAC); err != nil {
		t.Fatal(err)
	}
	checkProfile := func(profile *model.DHCPObservation) {
		t.Helper()
		if profile == nil || profile.Platform != "Apple" || profile.OSFamily != "" || profile.DeviceType != "" || profile.Confidence != "inferred" || !profile.FingerprintAt.Equal(renew.ObservedAt) {
			t.Fatalf("historical sample did not resolve: %+v", profile)
		}
	}
	results, err = p.DHCPObservations(ctx, "branch", want.ID, "renamed-client", 50, 0)
	if err != nil || len(results.Observations) != 1 {
		t.Fatalf("historical profile: %+v %v", results, err)
	}
	checkProfile(&results.Observations[0])
	sessions, err = p.RadiusSiteSessions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	matched := 0
	for _, s := range sessions {
		if s.Site == "branch" && s.AccountingID == "s1" {
			checkProfile(s.Endpoint.DHCP)
			matched++
		}
	}
	if matched != 1 {
		t.Fatalf("expected one matching historical session, got %d", matched)
	}
	var storedConfidence string
	if err = p.pool.QueryRow(ctx, `SELECT observation->>'confidence' FROM site_dhcp_observations WHERE site='branch' AND network=$1 AND mac=$2`, want.ID, renew.MAC).Scan(&storedConfidence); err != nil || storedConfidence != "unknown" {
		t.Fatalf("reading changed stored evidence: %q %v", storedConfidence, err)
	}
	// A new upload from an old agent is indexed under its inferred platform, too.
	renew.ObservedAt = renew.ObservedAt.Add(time.Second)
	ingest("primary", "branch", 4, spool.KindDHCPObservation, renew)
	results, err = p.DHCPObservations(ctx, "branch", want.ID, "Apple", 50, 0)
	if err != nil || len(results.Observations) != 1 {
		t.Fatalf("new profile from old agent: %+v %v", results, err)
	}
	checkProfile(&results.Observations[0])
	want.Mode = "disabled"
	stopped, err := p.SaveSiteDHCP(ctx, "branch", model.DHCPConfig{Revision: 1, Networks: []model.DHCPNetwork{want}})
	if err != nil || stopped.Revision != 2 {
		t.Fatalf("disable %v", err)
	}
	ingest("primary", "branch", 5, spool.KindDHCPObservation, e)
	results, err = p.DHCPObservations(ctx, "branch", "", "", 50, 0)
	if err != nil || results.Total != 0 {
		t.Fatalf("stale observation accepted: %v, %d", err, results.Total)
	}
	restored, err = p.NodeDHCP(ctx, "standby", "standby-token")
	if err != nil || len(restored.Networks) != 0 {
		t.Fatalf("disabled scope assigned: %v", err)
	}
	if _, err = p.SaveSiteDHCP(ctx, "branch", model.DHCPConfig{Revision: 2, Networks: []model.DHCPNetwork{}}); err != nil {
		t.Fatal(err)
	}
	if err = p.DeleteNode(ctx, "standby"); !errors.Is(err, ErrDHCPAssigned) {
		t.Fatal("lost offline fence", err)
	}
	want.Mode = "server"
	want.ID = "replacement"
	want.PrimaryNode = "collector"
	want.StandbyNode = ""
	want.StandbyInterface = ""
	next := model.DHCPConfig{Revision: 3, Networks: []model.DHCPNetwork{want}}
	if _, err = p.SaveSiteDHCP(ctx, "branch", next); !errors.Is(err, ErrDHCPHandoff) {
		t.Fatal("offline fence bypassed", err)
	}
	for _, id := range []string{"primary", "standby"} {
		if err = p.NodeHeartbeat(ctx, id, NodeStatus{ServiceStatus: map[string]ServiceStatus{"dhcp": {Reporting: true, State: "disabled", Revision: 3}}}); err != nil {
			t.Fatal(err)
		}
	}
	fresh, err := p.SiteDHCP(ctx, "branch")
	if err != nil || len(fresh.Retirements) != 2 || fresh.Retirements[0].ReleaseAfter == nil {
		t.Fatalf("expired lease visibility %+v %v", fresh.Retirements, err)
	}
	if _, err = p.SaveSiteDHCP(ctx, "branch", next); !errors.Is(err, ErrDHCPHandoff) {
		t.Fatal("outstanding leases ignored", err)
	}
	if err = p.DeleteSite(ctx, "branch"); !errors.Is(err, ErrDHCPHandoff) {
		t.Fatal("site delete bypassed fence", err)
	}
	if _, err = p.pool.Exec(ctx, `UPDATE site_dhcp_retirements SET acknowledged_at=now()-interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	if _, err = p.SaveSiteDHCP(ctx, "branch", next); err != nil {
		t.Fatal("expired handoff did not release", err)
	}
	if err = p.DeleteNode(ctx, "standby"); err != nil {
		t.Fatal(err)
	}
}
