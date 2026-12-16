package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/spool"
)

func TestAuthHostnameAcrossRenewal(t *testing.T) {
	p, ctx := distTestStore(t)
	check := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	const site, node, nas, mac, client = "east", "n1", "192.0.2.1", "02:01:02:03:04:05", "10.20.0.120"
	check(p.UpsertSite(ctx, Site{Name: site}))
	services := []string{"radius"}
	check(p.CreateNode(ctx, Node{ID: node, Site: site, Services: services}, "test", time.Now().Add(time.Hour)))
	check(p.EnrollNode(ctx, node, "test", "test-node", services, "1"))
	net := model.DHCPNetwork{ID: "staff", Name: "Staff", Mode: "server", Interface: "eth1", VLAN: 10, CIDR: "10.20.0.0/24", PrimaryNode: node, PrimaryIP: "10.20.0.2", PoolStart: "10.20.0.100", PoolEnd: "10.20.0.200", LeaseSeconds: 3600, NASIPs: []string{nas}}
	cfg, e := p.SaveSiteDHCP(ctx, site, model.DHCPConfig{Networks: []model.DHCPNetwork{net}})
	check(e)
	start := time.Now().UTC().Truncate(time.Second).Add(-40 * time.Minute)
	endpoint := &model.RadiusEndpointInfo{MAC: mac, SSID: "staff"}
	check(p.WriteAuthLog(ctx, []model.AuthEvent{{Time: start, Node: node, Site: site, Protocol: "radius", Username: "sample", NASIP: nas, Method: "pap", Result: "success", Endpoint: endpoint}}))
	check(p.WriteAcctRadius(ctx, []model.RadiusAcctEvent{{Time: start.Add(2 * time.Second), Node: node, Site: site, Username: "sample", NASIP: nas, Status: "start", SessionID: "s1", FramedIP: client, Endpoint: endpoint}}))
	for i, d := range []time.Duration{5 * time.Second, 20 * time.Second, 30 * time.Minute} {
		v := model.DHCPObservation{Network: net.ID, Generation: cfg.Networks[0].Generation, Source: "server", VLAN: 10, MAC: mac, Hostname: []string{"sample-client", "sample-client", "renamed"}[i], ObservedAt: start.Add(d), IP: client, Confidence: "inferred", Platform: "Android", Evidence: "test example"}
		if i == 0 {
			v.Confidence, v.Platform, v.Evidence = "unknown", "", ""
		}
		raw, e := json.Marshal(v)
		check(e)
		_, e = p.IngestNodeEvents(ctx, node, site, spool.KindDHCPObservation, []NodeEvent{{Seq: int64(i + 1), Event: raw}})
		check(e)
		auth, e := p.LookupAuthLog(ctx, AuthLogFilter{Protocol: "radius", Username: "sample", Limit: 3})
		check(e)
		if len(auth) != 1 || auth[0].Endpoint == nil || auth[0].ClientIP != client {
			t.Fatal("missing accounting association")
		}
		x := auth[0].Endpoint.DHCP
		if x == nil || x.Hostname != "sample-client" || (i > 0 && x.Platform != "Android") || (i == 0 && x.Platform != "") {
			t.Fatalf("lost earlier identity after %v: %+v", d, x)
		}
	}
}

func TestBuiltinUpsertsDoNotAdvanceVersion(t *testing.T) {
	pg, ctx := distTestStore(t)
	var first int64
	for i := 0; i < 3; i++ {
		if err := pg.EnsureBuiltinCommandSets(ctx); err != nil {
			t.Fatal(err)
		}
		if err := pg.EnsureBuiltinTacacsProfiles(ctx); err != nil {
			t.Fatal(err)
		}
		cfg, version, err := pg.LoadConfig(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = version
		}
		if first != version || len(cfg.CommandSets) == 0 || len(cfg.TacacsProfiles) == 0 {
			t.Fatalf("unexpected builtin version %d → %d", first, version)
		}
	}
}

func TestSelectedGatewayReferences(t *testing.T) {
	pg, ctx := distTestStore(t)
	data, err := json.Marshal(model.PortalSettings{GatewayEnabled: true, GatewayDevices: []string{"guest-edge"}, Password: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.PutSetting(ctx, "portal", data); !errors.Is(err, ErrPortalGateway) {
		t.Fatalf("missing gateway: %v", err)
	}
	if err := pg.CreateDevice(ctx, model.Device{Name: "guest-edge", IP: "192.0.2.6", AuthProtocols: []string{"radius"}, RadiusSecret: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.PutSetting(ctx, "portal", data); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteDevice(ctx, "guest-edge"); !errors.Is(err, ErrPortalGateway) {
		t.Fatalf("delete referenced gateway: %v", err)
	}
	if err := pg.PutSetting(ctx, "portal", json.RawMessage("{}")); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteDevice(ctx, "guest-edge"); err != nil {
		t.Fatal(err)
	}
}

func TestDeviceSnapshotCannotClearConfiguredIdentities(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.CreateDevice(ctx, model.Device{Name: "restore-edge", IP: "192.0.2.61", AuthProtocols: []string{"radius"}, RadiusSecret: "fixture"}); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := pg.LoadExportConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.ImportConfig(ctx, cfg); err != nil {
		t.Fatal("re-import into inventory only", err)
	}
	if err := pg.CreateUser(ctx, model.User{Username: "keep-on-restore", Hash: "test-only"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.ImportConfig(ctx, cfg); !errors.Is(err, ErrRestoreWouldClear) {
		t.Fatalf("expected restore guard, got %v", err)
	}
	live, _, err := pg.LoadConfig(ctx)
	if err != nil || len(live.Users) != 1 || live.Users[0].Username != "keep-on-restore" {
		t.Fatal("restore changed users", err)
	}
}

func TestScheduleDoesNotInvalidateNodeConfig(t *testing.T) {
	pg, ctx := distTestStore(t)
	before, err := pg.ConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = pg.PutSetting(ctx, "backup", json.RawMessage(`{"enabled":true,"hour":2,"keep":7}`)); err != nil {
		t.Fatal(err)
	}
	after, err := pg.ConfigVersion(ctx)
	if err != nil || before != after {
		t.Fatal("backup schedule changed node config", err)
	}
}
