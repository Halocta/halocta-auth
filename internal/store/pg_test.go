package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/policy"
	"halocta/internal/snapshot"
)

// Runs only when HALOCTA_PG_TEST_DSN points at a disposable database; the
// test drops and recreates the schema. No effect on the normal go test run.
const pgTestDSN = "HALOCTA_PG_TEST_DSN"

func TestPGStoreRoundTrip(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skipf("set %s to run the PostgreSQL integration test", pgTestDSN)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)

	hash, err := identity.HashWith(identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}, "secret")
	if err != nil {
		t.Fatal(err)
	}
	seed := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users (username, full_name, groups, password_hash) VALUES
		   ('alice', 'Alice Chen', '{netadmins}', $1)`, []any{hash}},
		{`INSERT INTO devices (name, ip, groups) VALUES
		   ('core-sw', '10.1.2.3', '{core}'),
		   ('branch-sw', '10.1.0.0/16', '{branch}')`, nil},
		{`INSERT INTO policies (name, priority, enabled, match, allow, outputs) VALUES
		   ('netadmins', 10, true,
		    '{"user_groups":["netadmins"],"protocol":"tacacs"}'::jsonb, true,
		    '{"priv_lvl":15,"cmd_deny":["conf.*","reload.*"]}'::jsonb)`, nil},
		{`INSERT INTO config_versions (version, changelog) VALUES (2, 'seed')`, nil},
	}
	for _, s := range seed {
		if _, err := pg.pool.Exec(ctx, s.sql, s.args...); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	// Load: one consistent generation.
	cfg, version, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if version != 2 {
		t.Fatalf("version = %d, want 2", version)
	}
	if len(cfg.Users) != 1 || cfg.Users[0].Username != "alice" ||
		len(cfg.Users[0].Groups) != 1 || cfg.Users[0].Groups[0] != "netadmins" {
		t.Fatalf("users = %+v", cfg.Users)
	}
	if len(cfg.Devices) != 2 {
		t.Fatalf("devices = %+v", cfg.Devices)
	}
	if len(cfg.Policies) != 1 || cfg.Policies[0].Name != "netadmins" {
		t.Fatalf("policies = %+v", cfg.Policies)
	}
	if cfg.Policies[0].Outputs.PrivLvl == nil || *cfg.Policies[0].Outputs.PrivLvl != 15 {
		t.Fatalf("outputs jsonb not decoded: %+v", cfg.Policies[0].Outputs)
	}

	// The loaded config must build into a working snapshot.
	snap, err := snapshot.Build(version, cfg)
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !identity.Verify(cfg.Users[0].Hash, "secret") {
		t.Fatal("hash from database does not verify")
	}
	res := snap.Policies.Evaluate(policy.Request{Username: "alice", UserGroups: []string{"netadmins"}, Protocol: "tacacs"})
	if !res.Allowed || policy.PrivLvl(res) != 15 {
		t.Fatalf("policy from database: %+v", res)
	}
	if dev, _, ok := snap.DeviceByIP("10.1.9.9"); !ok || dev.Name != "branch-sw" {
		t.Fatalf("device CIDR resolution: %+v ok=%v", dev, ok)
	}

	// Accounting: COPY into the partitioned table.
	events := []model.AcctEvent{
		{Time: time.Now(), Node: "t", Protocol: "tacacs", Session: 7, Kind: "start",
			Username: "alice", Port: "tty0", RemAddr: "10.0.0.1", Cmd: "show version",
			Args: []string{"task_id=1", "cmd=show version"}},
		{Time: time.Now(), Node: "t", Protocol: "tacacs", Session: 7, Kind: "stop",
			Username: "alice", Port: "tty0", RemAddr: "10.0.0.1"},
	}
	if err := pg.WriteAcct(ctx, events); err != nil {
		t.Fatalf("write acct: %v", err)
	}
	var node, kind string
	var args []string
	err = pg.pool.QueryRow(ctx,
		`SELECT node_id, kind, args FROM acct_tacacs WHERE session_id = 7 AND kind = 'start'`).
		Scan(&node, &kind, &args)
	if err != nil {
		t.Fatalf("query acct: %v", err)
	}
	if node != "t" || kind != "start" || len(args) != 2 {
		t.Fatalf("acct row: node=%s kind=%s args=%v", node, kind, args)
	}
	var total int
	if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM acct_tacacs`).Scan(&total); err != nil {
		t.Fatal(err)
	}
	if total != 2 {
		t.Fatalf("total acct rows = %d, want 2", total)
	}
}

// applySchema drops and recreates everything from schema.sql, so each test
// starts from a clean slate regardless of what earlier tests (or a previous
// run) left behind.
func applySchema(t *testing.T, ctx context.Context, pg *PG) {
	t.Helper()
	for _, drop := range []string{
		`DROP TABLE IF EXISTS admin_role_sites, admin_role_bindings, admin_roles CASCADE`,
		`DROP TABLE IF EXISTS site_dhcp_retirements,site_dhcp_observations, site_dhcp_networks, site_dhcp_ha_keys CASCADE`,
		`DROP TABLE IF EXISTS oui_prefixes, oui_updates`,
		`DROP TABLE IF EXISTS acct_tacacs CASCADE`,
		`DROP TABLE IF EXISTS wireless_device_leases`,
		`DROP TABLE IF EXISTS directory_users CASCADE`,
		`DROP TABLE IF EXISTS mfa_accounts CASCADE`,
		`DROP TABLE IF EXISTS users CASCADE`,
		`DROP TABLE IF EXISTS devices CASCADE`,
		`DROP TABLE IF EXISTS policies CASCADE`,
		`DROP TABLE IF EXISTS config_versions CASCADE`,
		`DROP TABLE IF EXISTS command_sets CASCADE`,
		`DROP TABLE IF EXISTS tacacs_profiles CASCADE`,
		`DROP TABLE IF EXISTS radius_profiles CASCADE`,
		`DROP TABLE IF EXISTS identity_sources CASCADE`,
		`DROP TABLE IF EXISTS user_groups CASCADE`,
		`DROP TABLE IF EXISTS authz_logs CASCADE`,
		`DROP TABLE IF EXISTS authn_logs CASCADE`,
		`DROP TABLE IF EXISTS acct_radius CASCADE`,
		`DROP TABLE IF EXISTS log_targets CASCADE`,
		`DROP TABLE IF EXISTS ad_members CASCADE`,
		`DROP TABLE IF EXISTS management_host, sso_node_roles, deployment_global_site, management_node_placement CASCADE`,
		`DROP TABLE IF EXISTS nodes CASCADE`,
		`DROP TABLE IF EXISTS node_event_progress CASCADE`,
		`DROP TABLE IF EXISTS site_portal_profile_apps, site_portal_apps CASCADE`,
		`DROP TABLE IF EXISTS site_portal_grants, site_portal_passes CASCADE`,
		`DROP TABLE IF EXISTS sites CASCADE`,
		`DROP TABLE IF EXISTS admin_audit CASCADE`,
		`DROP TABLE IF EXISTS admin_accounts CASCADE`,
		`DROP TABLE IF EXISTS admin_sessions CASCADE`,
		`DROP TABLE IF EXISTS radius_disconnects, radius_site_sessions CASCADE`,
		`DROP TABLE IF EXISTS https_service_members, https_services, https_certificate_versions, https_certificate_assets, certificate_preparations, certificate_requests, certificate_templates CASCADE`,
		`DROP TABLE IF EXISTS certificates CASCADE`,
		`DROP TABLE IF EXISTS device_groups CASCADE`,
		`DROP TABLE IF EXISTS endpoint_groups CASCADE`,
		`DROP TABLE IF EXISTS endpoints CASCADE`,
		`DROP TABLE IF EXISTS identity_sequences CASCADE`,
		`DROP TABLE IF EXISTS settings CASCADE`,
		`DROP TABLE IF EXISTS time_ranges CASCADE`,
	} {
		if _, err := pg.pool.Exec(ctx, drop); err != nil {
			t.Fatalf("drop: %v", err)
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "postgres", "schema.sql"))
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	// Let PostgreSQL parse the complete script, including dollar-quoted functions.
	if _, err := pg.pool.Exec(ctx, string(raw)); err != nil {
		t.Fatalf("apply schema: %v", err)
	}
}
