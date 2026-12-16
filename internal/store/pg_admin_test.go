package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
)

// Runs only with HALOCTA_PG_TEST_DSN; drops and recreates the schema.
func TestPGAdminRoundTrip(t *testing.T) {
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
	t.Run("reset and concurrent login", func(t *testing.T) {
		const user = "reset-fixture"
		if err := pg.UpsertAdminAccount(ctx, user, "verified-old", "operator"); err != nil {
			t.Fatal(err)
		}
		session := Session{Username: user, TokenHash: []byte("isolated-reset-check"), ExpiresAt: time.Now().Add(time.Hour)}
		if err := pg.CreateVerifiedSession(ctx, session, "verified-old"); err != nil {
			t.Fatal(err)
		}
		if err := pg.UpsertAdminAccount(ctx, user, "verified-new", "operator"); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.LookupSession(ctx, session.TokenHash); !errors.Is(err, ErrNotFound) {
			t.Fatalf("reset session lookup: %v", err)
		}
		if err := pg.CreateVerifiedSession(ctx, session, "verified-old"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("stale verification: %v", err)
		}
		if err := pg.CreateVerifiedSession(ctx, session, "verified-new"); err != nil {
			t.Fatal(err)
		}
		if err := pg.DeleteAdminAccount(ctx, user); err != nil {
			t.Fatal(err)
		}
	})

	fast := identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}
	adminHash, _ := identity.HashWith(fast, "password1")
	if err := pg.EnsureAdmin(ctx, "admin", adminHash, "admin"); err != nil {
		t.Fatalf("ensure admin: %v", err)
	}
	if err := pg.EnsureInitialAdmin(ctx, "obsolete-bootstrap", adminHash); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.LookupAdmin(ctx, "obsolete-bootstrap"); !errors.Is(err, ErrNotFound) {
		t.Fatal("bootstrap recreated an account on a populated installation")
	}
	// EnsureAdmin never overwrites.
	otherHash, _ := identity.HashWith(fast, "other-password")
	if err := pg.EnsureAdmin(ctx, "admin", otherHash, "admin"); err != nil {
		t.Fatalf("ensure again: %v", err)
	}
	acct, err := pg.LookupAdmin(ctx, "admin")
	if err != nil || !identity.Verify(acct.Hash, "password1") {
		t.Fatalf("admin hash overwritten or lookup failed: %+v %v", acct, err)
	}

	// Writes bump the config version.
	_, v0, _ := pg.LoadConfig(ctx)
	userHash, _ := identity.HashWith(fast, "wonderland1")
	if err := pg.UpsertUser(ctx, model.User{Username: "alice", Groups: []string{"netadmins"}, Hash: userHash}); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	if err := pg.UpsertDevice(ctx, model.Device{Name: "sw1", IP: "10.1.0.0/16", Groups: []string{"branch"}}); err != nil {
		t.Fatalf("upsert device: %v", err)
	}
	if err := pg.UpsertPolicy(ctx, model.Policy{
		Name: "netadmins", Priority: 10, Enabled: true, Allow: true,
		Match:   model.Match{UserGroups: []string{"netadmins"}},
		Outputs: model.Outputs{CmdDeny: []string{"reload"}},
	}); err != nil {
		t.Fatalf("upsert policy: %v", err)
	}
	cfg, v1, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if v1 <= v0 {
		t.Fatalf("version did not increase: %d -> %d", v0, v1)
	}
	if len(cfg.Users) != 1 || len(cfg.Devices) != 1 || len(cfg.Policies) != 1 {
		t.Fatalf("config = %+v", cfg)
	}

	// Missing rows map to ErrNotFound.
	if err := pg.DeleteUser(ctx, "ghost"); err != ErrNotFound {
		t.Fatalf("delete missing user = %v, want ErrNotFound", err)
	}
	if err := pg.DeletePolicy(ctx, "nope"); err != ErrNotFound {
		t.Fatalf("delete missing policy = %v, want ErrNotFound", err)
	}

	// Sessions round-trip and delete.
	sess := Session{TokenHash: []byte{1, 2, 3}, Username: "admin", ExpiresAt: time.Now().Add(time.Hour)}
	if err := pg.CreateSession(ctx, sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	got, err := pg.LookupSession(ctx, sess.TokenHash)
	if err != nil || got.Username != "admin" {
		t.Fatalf("lookup session: %+v %v", got, err)
	}
	if err := pg.DeleteSession(ctx, sess.TokenHash); err != nil {
		t.Fatalf("delete session: %v", err)
	}
	if _, err := pg.LookupSession(ctx, sess.TokenHash); err != ErrNotFound {
		t.Fatalf("deleted session lookup = %v, want ErrNotFound", err)
	}

	// Accounting lands and reads back newest-first.
	if err := pg.WriteAcct(ctx, []model.AcctEvent{
		{Time: time.Now().Add(-time.Minute), Node: "n1", Protocol: "tacacs", NAS: "10.0.0.9", Session: 1, Kind: "update", Username: "alice", RemAddr: "10.1.1.1"},
		{Time: time.Now(), Node: "n1", Protocol: "tacacs", NAS: "10.0.0.9", Session: 1, Kind: "stop", Username: "alice", RemAddr: "10.1.1.1",
			Args: []string{"elapsed_time=5", "disc-cause=3"}},
		{Time: time.Now(), Node: "n1", Protocol: "tacacs", NAS: "10.0.0.9", Session: 2, Kind: "stop", Username: "bob", Cmd: "Show Clock <cr>"},
	}); err != nil {
		t.Fatalf("write acct: %v", err)
	}
	events, err := pg.LookupAcct(ctx, AcctFilter{Username: "alice", Limit: 10})
	if err != nil || len(events) != 2 || events[0].Kind != "stop" {
		t.Fatalf("lookup acct: %d events, first=%+v, err=%v", len(events), events, err)
	}
	if events[1].NAS != "10.0.0.9" || events[1].Event() != "session-start" || events[0].Event() != "session-end" {
		t.Fatalf("acct device/event: start=%+v end=%+v", events[1], events[0])
	}

	// Server-side filters: the event class and a case-insensitive search
	// over user, command and addresses.
	only, err := pg.LookupAcct(ctx, AcctFilter{Event: "command", Limit: 10})
	if err != nil || len(only) != 1 || only[0].Cmd != "Show Clock <cr>" {
		t.Fatalf("command filter: %+v err=%v", only, err)
	}
	sessions, err := pg.LookupAcct(ctx, AcctFilter{Event: "session-start", Limit: 10})
	if err != nil || len(sessions) != 1 || sessions[0].Username != "alice" {
		t.Fatalf("session-start filter: %+v err=%v", sessions, err)
	}
	if hits, err := pg.LookupAcct(ctx, AcctFilter{Q: "10.0.0.9", Limit: 10}); err != nil || len(hits) != 3 {
		t.Fatalf("device search: %d hits err=%v", len(hits), err)
	}
	if hits, err := pg.LookupAcct(ctx, AcctFilter{Q: "show clock", Limit: 10}); err != nil || len(hits) != 1 || hits[0].Username != "bob" {
		t.Fatalf("command search: %+v err=%v", hits, err)
	}
	if hits, err := pg.LookupAcct(ctx, AcctFilter{NASIP: "10.0.0.9", Limit: 10}); err != nil || len(hits) != 3 {
		t.Fatalf("device filter: %d hits err=%v", len(hits), err)
	}
	if hits, err := pg.LookupAcct(ctx, AcctFilter{NASIP: "10.0.0.10", Limit: 10}); err != nil || len(hits) != 0 {
		t.Fatalf("device filter must match the whole address: %+v err=%v", hits, err)
	}

	// The FortiGate reason contains the command line only for cmd_acct.
	for i, tc := range []struct {
		event, cmd, reason, want string
	}{
		{"cmd_acct", "Get", `"get system status"`, "get system status"},
		{"cmd_acct", "Show", `"show "two  words""`, `show "two  words"`},
		{"cmd_acct", "Get", `""`, "Get"},
		{"sys_acct", "", "Administrator logged in", ""},
	} {
		ev := model.AcctEvent{Time: time.Now(), Protocol: "tacacs", Session: uint32(i + 10), NAS: "10.0.0.20", Kind: "stop", Cmd: tc.cmd,
			Args: []string{"service=fortigate", "event=" + tc.event, "reason=" + tc.reason}}
		if err := pg.WriteAcct(ctx, []model.AcctEvent{ev}); err != nil {
			t.Fatal(err)
		}
		hits, err := pg.LookupAcct(ctx, AcctFilter{NASIP: ev.NAS, Q: strings.ToLower(tc.want), Limit: 1})
		if err != nil || len(hits) != 1 || hits[0].Cmd != tc.want || hits[0].Session != ev.Session {
			t.Fatalf("FortiGate %s: got %+v, err=%v, want %q", tc.event, hits, err, tc.want)
		}
	}

	change := model.AcctEvent{Time: time.Now(), Protocol: "tacacs", NAS: "10.0.0.21", Kind: "stop",
		Args: []string{"service=fortigate", "event=sys_acct", `reason="Edit system.interface dmz"`}}
	if err := pg.WriteAcct(ctx, []model.AcctEvent{change}); err != nil {
		t.Fatal(err)
	}
	hits, err := pg.LookupAcct(ctx, AcctFilter{Event: "config-change", Q: "dmz", Limit: 1})
	if err != nil || len(hits) != 1 || hits[0].Event() != "config-change" || hits[0].Detail != "Edit system.interface dmz" {
		t.Fatalf("FortiGate change filter: %+v err=%v", hits, err)
	}
	if hits, err := pg.LookupAcct(ctx, AcctFilter{NASIP: change.NAS, Event: "session-end", Limit: 1}); err != nil || len(hits) != 0 {
		t.Fatalf("FortiGate configuration reported as logout: %+v err=%v", hits, err)
	}

	// Audit rows land.
	if err := pg.WriteAudit(ctx, AuditEntry{Username: "admin", Action: "user.create", Detail: map[string]any{"username": "alice"}}); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	var auditCount int
	if err := pg.pool.QueryRow(ctx, `SELECT count(*) FROM admin_audit`).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("admin_audit rows = %d err=%v", auditCount, err)
	}
}

// TestPGLogFilters covers the server-side filters the log pages rely on:
// outcome groups, free-text search and the time floor.
func TestPGLogFilters(t *testing.T) {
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

	old := time.Now().Add(-48 * time.Hour)
	if err := pg.WriteAuthLog(ctx, []model.AuthEvent{
		{Time: old, Node: "n1", Protocol: "tacacs", Username: "alice", NASIP: "10.0.0.1", Method: "ascii", Result: "success"},
		{Time: time.Now(), Node: "n1", Protocol: "tacacs", Username: "alice", NASIP: "10.0.0.1", Method: "ascii", Result: "invalid"},
		{Time: time.Now(), Node: "n1", Protocol: "tacacs", Username: "alice", NASIP: "10.0.0.1", Method: "ascii", Result: "locked"},
		{Time: time.Now(), Node: "n1", Protocol: "radius", Username: "bob", Site: "branch", NASIP: "10.0.0.2", Method: "pap", Result: "success",
			Endpoint: &model.RadiusEndpointInfo{MAC: "02:a0:b0:01:02:03", BSSID: "02:a0:b0:04:05:06"}},
	}); err != nil {
		t.Fatalf("write authn: %v", err)
	}
	lastHour := time.Now().Add(-time.Hour)
	for _, c := range []struct {
		name string
		f    AuthLogFilter
		want int
	}{
		{"tacacs only", AuthLogFilter{Protocol: "tacacs", Limit: 10}, 3},
		{"every failure", AuthLogFilter{Result: "failure", Limit: 10}, 2},
		{"one outcome", AuthLogFilter{Result: "locked", Limit: 10}, 1},
		{"by device", AuthLogFilter{Q: "10.0.0.2", Limit: 10}, 1},
		{"by user", AuthLogFilter{Q: "alice", Limit: 10}, 3},
		{"exact endpoint MAC", AuthLogFilter{EndpointMAC: "02:a0:b0:01:02:03", Site: "branch", Protocol: "radius", Limit: 10}, 1},
		{"same MAC, other site", AuthLogFilter{EndpointMAC: "02:a0:b0:01:02:03", Site: "other", Limit: 10}, 0},
		{"AP MAC is not the client MAC", AuthLogFilter{EndpointMAC: "02:a0:b0:04:05:06", Limit: 10}, 0},
		{"since an hour ago", AuthLogFilter{From: lastHour, Limit: 10}, 3},
	} {
		events, err := pg.LookupAuthLog(ctx, c.f)
		if err != nil || len(events) != c.want {
			t.Errorf("authn %s: %d events (want %d), err=%v", c.name, len(events), c.want, err)
		}
	}

	if err := pg.WriteAuthzLog(ctx, []model.AuthzEvent{
		{Time: old, Protocol: "tacacs", Username: "alice", NASIP: "10.0.0.1", Kind: "command", Cmd: "show clock", Result: "permit", Policy: "ops"},
		{Time: time.Now(), Protocol: "tacacs", Username: "alice", NASIP: "10.0.0.1", Device: "lab-sw", Kind: "exec", Result: "permit", Policy: "ops", Detail: "priv-lvl=15"},
		{Time: time.Now(), Protocol: "tacacs", Username: "bob", NASIP: "10.0.0.2", Kind: "command", Cmd: "Reload", Result: "deny", Reason: "command not permitted", Policy: "ops"},
	}); err != nil {
		t.Fatalf("write authz: %v", err)
	}
	for _, c := range []struct {
		name string
		f    AuthzLogFilter
		want int
	}{
		{"denials", AuthzLogFilter{Result: "deny", Limit: 10}, 1},
		{"session grants", AuthzLogFilter{Kind: "exec", Limit: 10}, 1},
		{"older grants", AuthzLogFilter{Protocol: "tacacs", To: lastHour, Limit: 10}, 1},
		{"command, case-insensitive", AuthzLogFilter{Cmd: "reload", Limit: 10}, 1},
		{"by device name", AuthzLogFilter{Q: "lab-sw", Limit: 10}, 1},
		{"search command", AuthzLogFilter{Q: "reload", Limit: 10}, 1},
		{"since an hour ago", AuthzLogFilter{From: lastHour, Limit: 10}, 2},
	} {
		events, err := pg.LookupAuthzLog(ctx, c.f)
		if err != nil || len(events) != c.want {
			t.Errorf("authz %s: %d events (want %d), err=%v", c.name, len(events), c.want, err)
		}
	}
	grants, err := pg.LookupAuthzLog(ctx, AuthzLogFilter{Kind: "exec", Limit: 10})
	if err != nil || len(grants) != 1 || grants[0].Detail != "priv-lvl=15" {
		t.Errorf("exec grant detail: %+v err=%v", grants, err)
	}
}

// Configuration writers bump a version computed as MAX + 1, so two
// concurrent writes would pick the same number and one would fail on the
// primary key. Writers must be serialized instead.
func TestPGConcurrentConfigWrites(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skipf("set %s to run the PostgreSQL integration test", pgTestDSN)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)

	const writers = 12
	errs := make(chan error, writers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			name := fmt.Sprintf("sw-%02d", i)
			errs <- pg.UpsertDevice(ctx, model.Device{Name: name, IP: fmt.Sprintf("10.9.%d.%d/32", i/256, i%256+1)})
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	failed := 0
	for err := range errs {
		if err != nil {
			failed++
			if failed <= 3 {
				t.Errorf("concurrent write failed: %v", err)
			}
		}
	}
	if failed > 0 {
		t.Fatalf("%d of %d concurrent writes failed", failed, writers)
	}
	var versions, distinct int
	if err := pg.pool.QueryRow(ctx, `SELECT count(*), count(DISTINCT version) FROM config_versions`).Scan(&versions, &distinct); err != nil {
		t.Fatal(err)
	}
	if versions != distinct {
		t.Errorf("config_versions has %d rows but %d distinct versions", versions, distinct)
	}
}

// The built-in command sets are seeded once: present after the first run,
// untouched after an admin edits one, and never deletable.
func TestPGEnsureBuiltinCommandSets(t *testing.T) {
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

	if err := pg.EnsureBuiltinCommandSets(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, _, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]model.CommandSet{}
	for _, cs := range cfg.CommandSets {
		byName[cs.Name] = cs
	}
	for _, want := range BuiltinCommandSets {
		got, ok := byName[want.Name]
		if !ok || !got.Builtin {
			t.Fatalf("built-in %s missing after seeding: %+v", want.Name, got)
		}
		if len(got.Entries) != len(want.Entries) {
			t.Errorf("built-in %s entries = %d, want %d", want.Name, len(got.Entries), len(want.Entries))
		}
	}

	// Built-in rows are read-only: the API rejects edits outright…
	edited := byName["network-operator"]
	edited.Description = "my own description"
	edited.Entries = []model.CommandRule{{Action: "permit", Pattern: `show version`}}
	if err := pg.UpsertCommandSet(ctx, edited); err != ErrReadOnly {
		t.Errorf("edit built-in = %v, want ErrReadOnly", err)
	}
	// …and drift under a built-in name is repaired by re-seeding, since the
	// shipped content always wins (but a user row with the same name would
	// not be touched).
	if _, err := pg.pool.Exec(ctx,
		`UPDATE command_sets SET description = 'polluted', entries = '[]' WHERE name = 'network-operator'`); err != nil {
		t.Fatalf("pollute: %v", err)
	}
	if err := pg.EnsureBuiltinCommandSets(ctx); err != nil {
		t.Fatalf("reseed: %v", err)
	}
	cfg, _, _ = pg.LoadConfig(ctx)
	for _, cs := range cfg.CommandSets {
		if cs.Name == "network-operator" {
			shipped := shippedCommandSet("network-operator")
			if cs.Description != shipped.Description || len(cs.Entries) != len(shipped.Entries) {
				t.Errorf("re-seeding did not restore shipped content: %+v", cs)
			}
			if !cs.Builtin {
				t.Errorf("re-seeding dropped the builtin flag: %+v", cs)
			}
		}
	}

	if err := pg.DeleteCommandSet(ctx, "network-admin"); err != ErrNotFound {
		t.Errorf("delete built-in = %v, want ErrNotFound (guarded)", err)
	}
}

func TestPGEnsureBuiltinTacacsProfiles(t *testing.T) {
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

	if err := pg.EnsureBuiltinTacacsProfiles(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	cfg, _, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]model.TacacsProfile{}
	for _, pr := range cfg.TacacsProfiles {
		byName[pr.Name] = pr
	}
	for _, want := range BuiltinTacacsProfiles {
		got, ok := byName[want.Name]
		if !ok || !got.Builtin {
			t.Fatalf("built-in %s missing after seeding: %+v", want.Name, got)
		}
		if (got.PrivLvl == nil) != (want.PrivLvl == nil) || got.PrivLvl != nil && *got.PrivLvl != *want.PrivLvl {
			t.Errorf("built-in %s priv_lvl = %v, want %v", want.Name, got.PrivLvl, want.PrivLvl)
		}
		if got.CommandSet != want.CommandSet {
			t.Errorf("built-in %s command_set = %q, want %q", want.Name, got.CommandSet, want.CommandSet)
		}
	}

	if readonly := byName["fortigate-readonly"]; !readonly.Builtin || len(readonly.Args) != 1 || readonly.Args[0] != "admin_prof=super_admin_readonly" {
		t.Fatalf("wrong FortiGate read-only grant: %+v", readonly)
	}
	// Built-in rows are read-only: the API rejects edits outright…
	edited := byName["readonly"]
	edited.Description = "my own description"
	edited.EnablePassword = "s3cr3t"
	if err := pg.UpsertTacacsProfile(ctx, edited); err != ErrReadOnly {
		t.Errorf("edit built-in = %v, want ErrReadOnly", err)
	}
	// …and drift under a built-in name is repaired by re-seeding, since the
	// shipped content always wins.
	if _, err := pg.pool.Exec(ctx,
		`UPDATE tacacs_profiles SET description = 'polluted', priv_lvl = 15 WHERE name = 'readonly'`); err != nil {
		t.Fatalf("pollute: %v", err)
	}
	if err := pg.EnsureBuiltinTacacsProfiles(ctx); err != nil {
		t.Fatalf("reseed: %v", err)
	}
	cfg, _, _ = pg.LoadConfig(ctx)
	for _, pr := range cfg.TacacsProfiles {
		if pr.Name == "readonly" {
			shipped := shippedTacacsProfile("readonly")
			if pr.Description != shipped.Description || (pr.PrivLvl == nil || *pr.PrivLvl != *shipped.PrivLvl) {
				t.Errorf("re-seeding did not restore shipped content: %+v", pr)
			}
			if !pr.Builtin {
				t.Errorf("re-seeding dropped the builtin flag: %+v", pr)
			}
		}
	}

	// A custom profile round-trips the enable password (it was silently
	// dropped before that was fixed).
	custom := model.TacacsProfile{
		Name: "ops-enable", Description: "ops with enable secret",
		PrivLvl: privLvl(5), CommandSet: "network-operator", EnablePassword: "s3cr3t",
	}
	if err := pg.UpsertTacacsProfile(ctx, custom); err != nil {
		t.Fatalf("upsert custom: %v", err)
	}
	cfg, _, _ = pg.LoadConfig(ctx)
	for _, pr := range cfg.TacacsProfiles {
		if pr.Name == "ops-enable" && pr.EnablePassword != "s3cr3t" {
			t.Errorf("enable_password not persisted: %+v", pr)
		}
	}

	if err := pg.DeleteTacacsProfile(ctx, "readonly"); err != ErrNotFound {
		t.Errorf("delete built-in = %v, want ErrNotFound (guarded)", err)
	}
}

// shippedCommandSet finds the shipped definition for one built-in command set.
func shippedCommandSet(name string) model.CommandSet {
	for _, cs := range BuiltinCommandSets {
		if cs.Name == name {
			return cs
		}
	}
	panic("shippedCommandSet: unknown " + name)
}

// shippedTacacsProfile finds the shipped definition for one built-in profile.
func shippedTacacsProfile(name string) model.TacacsProfile {
	for _, pr := range BuiltinTacacsProfiles {
		if pr.Name == name {
			return pr
		}
	}
	panic("shippedTacacsProfile: unknown " + name)
}

// TestPGRehashUserPassword: the CAS swap succeeds once, then the old hash
// no longer matches — a second swap on the same old hash is ErrNotFound,
// and a concurrent admin password change wins over the migration.
func TestPGRehashUserPassword(t *testing.T) {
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

	if err := pg.UpsertUser(ctx, model.User{Username: "alice", Hash: "hash-v1", Groups: []string{"g"}}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := pg.RehashUserPassword(ctx, "alice", "hash-v1", "hash-v2"); err != nil {
		t.Fatalf("rehash: %v", err)
	}
	cfg, _, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range cfg.Users {
		if u.Username == "alice" && u.Hash != "hash-v2" {
			t.Fatalf("hash not swapped: %q", u.Hash)
		}
	}
	if err := pg.RehashUserPassword(ctx, "alice", "hash-v1", "hash-v3"); err != ErrNotFound {
		t.Errorf("second CAS on stale hash = %v, want ErrNotFound", err)
	}
}

// TestPGTimeZoneRoundTrip: a user's and a user group's time zone persist
// and load into the snapshot's configuration; saving a user group advances
// the configuration version so the daemons reload; and an import restores
// what an export carries — zones, the device vendor, a profile's enable
// password and the built-in flags with their platform tags, none of which
// the import used to write.
func TestPGTimeZoneRoundTrip(t *testing.T) {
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

	if err := pg.EnsureBuiltinCommandSets(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pg.EnsureBuiltinTacacsProfiles(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertUser(ctx, model.User{Username: "alice", Groups: []string{"cn-ops"}, Hash: "h", TZ: "Asia/Shanghai"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertDevice(ctx, model.Device{Name: "sw1", IP: "10.0.0.1", Vendor: "cisco-nxos"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertTacacsProfile(ctx, model.TacacsProfile{
		Name: "ops-enable", PrivLvl: privLvl(5), EnablePassword: "s3cr3t",
	}); err != nil {
		t.Fatal(err)
	}

	// A user group save is a configuration change; other group flavors
	// are not part of the snapshot and do not advance the version.
	before, err := pg.ConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertGroup(ctx, "user", GroupRecord{Name: "cn-ops", Description: "China ops", TZ: "Asia/Shanghai"}); err != nil {
		t.Fatal(err)
	}
	after, err := pg.ConfigVersion(ctx)
	if err != nil || after == before {
		t.Errorf("user group save: version %d -> %d (err %v), want it to advance", before, after, err)
	}
	before = after
	if err := pg.UpsertGroup(ctx, "device", GroupRecord{Name: "core"}); err != nil {
		t.Fatal(err)
	}
	if after, _ = pg.ConfigVersion(ctx); after != before {
		t.Errorf("device group save advanced the version %d -> %d", before, after)
	}
	groups, err := pg.ListGroups(ctx, "user")
	if err != nil || len(groups) != 1 || groups[0].TZ != "Asia/Shanghai" {
		t.Errorf("user groups = %+v err=%v", groups, err)
	}
	if groups, err = pg.ListGroups(ctx, "device"); err != nil || len(groups) != 1 || groups[0].Name != "core" {
		t.Errorf("device groups = %+v err=%v", groups, err)
	}

	// What the loaded configuration says, by the labels the test checks.
	type loaded struct {
		userTZ, groupTZ, vendor, enablePW      string
		builtinProfile, builtinSetWithPlatform bool
	}
	read := func() loaded {
		cfg, _, err := pg.LoadConfig(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var l loaded
		for _, u := range cfg.Users {
			if u.Username == "alice" {
				l.userTZ = u.TZ
			}
		}
		for _, g := range cfg.UserGroups {
			if g.Name == "cn-ops" {
				l.groupTZ = g.TZ
			}
		}
		for _, d := range cfg.Devices {
			if d.Name == "sw1" {
				l.vendor = d.Vendor
			}
		}
		for _, p := range cfg.TacacsProfiles {
			if p.Name == "ops-enable" {
				l.enablePW = p.EnablePassword
			}
			if p.Name == "readonly" {
				l.builtinProfile = p.Builtin
			}
		}
		for _, cs := range cfg.CommandSets {
			if cs.Name == "cisco-admin" {
				l.builtinSetWithPlatform = cs.Builtin && cs.Platform == "cisco-ios"
			}
		}
		return l
	}
	want := loaded{
		userTZ: "Asia/Shanghai", groupTZ: "Asia/Shanghai", vendor: "cisco-nxos",
		enablePW: "s3cr3t", builtinProfile: true, builtinSetWithPlatform: true,
	}
	if got := read(); got != want {
		t.Fatalf("before import: %+v, want %+v", got, want)
	}

	// Export → import on the same data must come back identical.
	exported, _, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.ImportConfig(ctx, exported); err != nil {
		t.Fatalf("import: %v", err)
	}
	if got := read(); got != want {
		t.Errorf("after import: %+v, want %+v", got, want)
	}

	// An import without user groups (an older export) leaves them alone.
	older := exported
	older.UserGroups = nil
	if err := pg.ImportConfig(ctx, older); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != want {
		t.Errorf("after an import without user groups: %+v, want %+v", got, want)
	}
}

// TestPGTimeRangeEveryDay: a time range saved without weekdays (every day)
// must be storable — an omitted list used to arrive as NULL, which the NOT
// NULL column rejects, so only the UI (which always sends a list) could
// create one.
func TestPGTimeRangeEveryDay(t *testing.T) {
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

	for _, tz := range []string{"", "Asia/Shanghai", model.TimeZoneUser} {
		if err := pg.UpsertTimeRange(ctx, model.TimeRange{Name: "all-day", Start: "00:00", End: "23:59", TZ: tz}); err != nil {
			t.Fatalf("tz %q: upsert: %v", tz, err)
		}
	}
	cfg, _, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.TimeRanges) != 1 || len(cfg.TimeRanges[0].Weekdays) != 0 || cfg.TimeRanges[0].TZ != model.TimeZoneUser {
		t.Errorf("time ranges = %+v", cfg.TimeRanges)
	}
}

func TestPGPolicyWorkbench(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)
	for _, name := range []string{"wifi", "wifi-guest"} {
		if err := pg.UpsertPolicy(ctx, model.Policy{Name: name, Priority: 1, Enabled: true, Allow: true}); err != nil {
			t.Fatal(err)
		}
	}
	_, before, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	order := []OrderedPolicy{{"wifi-guest", 1}, {"wifi", 1}}
	if err := pg.ReorderPolicies(ctx, order); err != nil {
		t.Fatal(err)
	}
	for _, stale := range [][]OrderedPolicy{order, {{"wifi", 20}, {"wifi", 20}}, {{"wifi", 20}}} {
		if err := pg.ReorderPolicies(ctx, stale); err != ErrPolicyOrderChanged {
			t.Fatalf("stale order: %v", err)
		}
	}
	cfg, after, err := pg.LoadConfig(ctx)
	if err != nil || after != before+1 {
		t.Fatalf("config version %d -> %d: %v", before, after, err)
	}
	for _, p := range cfg.Policies {
		if p.Priority != map[string]int{"wifi": 20, "wifi-guest": 10}[p.Name] || !p.Allow || !p.Enabled {
			t.Fatalf("policy %+v", p)
		}
	}
	now := time.Now()
	for i, row := range []struct {
		name, site string
		ts         time.Time
	}{{"wifi", "east", now}, {"wifi", "west", now}, {"wifi-guest", "east", now}, {"wifi", "east", now.Add(-25 * time.Hour)}} {
		err := pg.WriteAuthzLog(ctx, []model.AuthzEvent{{Time: row.ts, Node: "node", Protocol: "radius", Username: fmt.Sprint(i), Kind: "network", Result: "permit", Policy: row.name, Site: row.site}})
		if err != nil {
			t.Fatal(err)
		}
	}
	hits, err := pg.PolicyActivity(ctx)
	if err != nil || len(hits) != 3 {
		t.Fatalf("activity %+v %v", hits, err)
	}
	for _, h := range hits {
		if h.Count != 1 {
			t.Fatalf("24h scope: %+v", h)
		}
	}
	events, err := pg.LookupAuthzLog(ctx, AuthzLogFilter{Protocol: "radius", Policy: "wifi", Site: "east", From: now.Add(-24 * time.Hour), Limit: 5})
	if err != nil || len(events) != 1 || events[0].Username != "0" {
		t.Fatalf("policy and site filter: %+v, %v", events, err)
	}
}

func TestPGDeviceAddresses(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)
	parent := model.Device{Name: "firewall", IP: "192.0.2.1", Vendor: "fortinet", VDOM: "mgt", TacacsKey: "test-tacacs"}
	child := model.Device{Name: "existing-endpoint", IP: "192.0.2.2", VDOM: "traffic", AddressDescription: "East wing", AuthProtocols: []string{"radius"}, RadiusSecret: "test-radius"}
	for _, d := range []model.Device{parent, child} {
		if err := pg.CreateDevice(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	child.ParentDevice = parent.Name
	if err := pg.UpsertDevice(ctx, child); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateDevice(ctx, model.Device{Name: "duplicate", ParentDevice: parent.Name, IP: child.IP + "/32"}); err != ErrDeviceAddress {
		t.Fatalf("duplicate address: %v", err)
	}
	if err := pg.CreateDevice(ctx, model.Device{Name: "nested", ParentDevice: child.Name, IP: "192.0.2.3"}); err != ErrDeviceParent {
		t.Fatalf("nested address: %v", err)
	}
	cfg, version, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.UpdateDeviceAtVersion(ctx, child, version-1); !errors.Is(err, ErrDeviceChanged) {
		t.Fatalf("stale address update: %v", err)
	}
	if len(cfg.Devices) != 2 {
		t.Fatalf("expected both addresses")
	}
	if err := pg.ImportConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range cfg.Devices {
		if d.Name == child.Name && (d.ParentDevice != parent.Name || d.VDOM != child.VDOM || d.AddressDescription != child.AddressDescription || len(d.AuthProtocols) != 1 || d.AuthProtocols[0] != "radius" || d.RadiusSecret != child.RadiusSecret || d.TacacsKey != "" || d.Vendor != parent.Vendor) {
			t.Fatal("child identity, credential or grouping lost")
		}
		if d.Name == parent.Name && (d.TacacsKey != parent.TacacsKey || d.RadiusSecret != "" || d.VDOM != parent.VDOM) {
			t.Fatal("parent credentials changed")
		}
	}
	child.ParentDevice = ""
	if err := pg.UpsertDevice(ctx, child); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteDevice(ctx, parent.Name); err != nil {
		t.Fatal(err)
	}
}

// A device is saved with all of its addresses as one thing: what is
// refused leaves it as it stood, keys move with the address they are, and
// the policies naming an entry follow it where its address goes.
func TestPGSaveDevice(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx := context.Background()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)
	if err := pg.UpsertSite(ctx, Site{Name: "hq"}); err != nil {
		t.Fatal(err)
	}
	// entries is the inventory by name; version is the configuration's.
	entries := func() map[string]model.Device {
		t.Helper()
		cfg, _, err := pg.LoadConfig(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]model.Device{}
		for _, d := range cfg.Devices {
			out[d.Name] = d
		}
		return out
	}
	version := func() int64 {
		t.Helper()
		_, version, err := pg.LoadConfig(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return version
	}
	office := model.Device{Name: "FW-01", IP: "192.0.2.20", Site: "hq", Vendor: "fortinet", Groups: []string{"edge"},
		AuthProtocols: []string{"radius"}, RadiusSecret: "fw-radius", RadiusSecretInfo: &model.KeyInfo{SetAt: time.Now()},
		AddressDescription: "办公网 VDOM", VDOM: "office"}
	ops := model.Device{Name: "FW-01@192.0.2.21", ParentDevice: "FW-01", IP: "192.0.2.21", Site: "hq", Vendor: "fortinet", Groups: []string{"edge"},
		AuthProtocols: []string{"tacacs"}, TacacsKey: "fw-tacacs", TacacsKeyInfo: &model.KeyInfo{SetAt: time.Now()},
		AddressDescription: "运维 VRF"}
	third := model.Device{Name: "FW-01@2001:db8::20", ParentDevice: "FW-01", IP: "2001:db8::20", Site: "hq", Vendor: "fortinet", Groups: []string{"edge"},
		AuthProtocols: []string{"radius", "tacacs"}, RadiusSecret: "v6-radius", TacacsKey: "v6-tacacs"}
	if err := pg.SaveDevice(ctx, []model.Device{office, ops}, "", nil); err != nil {
		t.Fatal(err)
	}
	if got := entries(); len(got) != 2 || got["FW-01@192.0.2.21"].RadiusSecret != "" || got["FW-01@192.0.2.21"].TacacsKey != "fw-tacacs" ||
		got["FW-01"].TacacsKey != "" || got["FW-01"].RadiusSecret != "fw-radius" || got["FW-01"].VDOM != "office" {
		t.Fatalf("saved device: %+v", got)
	}
	if err := pg.SaveDevice(ctx, []model.Device{office, ops}, "", nil); !errors.Is(err, ErrDeviceExists) {
		t.Fatalf("making a device that stands: %v", err)
	}

	// Another device's address, one address twice, a device read before
	// another change: each is refused, and nothing is written — the version
	// least of all.
	if err := pg.CreateDevice(ctx, model.Device{Name: "lab", IP: "192.0.2.50"}); err != nil {
		t.Fatal(err)
	}
	before, read := entries(), version()
	stale := read - 1
	taken, double := office, ops
	taken.IP = "192.0.2.50"
	double.IP = "192.0.2.20/32"
	for _, tc := range []struct {
		name    string
		entries []model.Device
		read    *int64
		refused error
	}{
		{"another device's address", []model.Device{taken, ops}, &read, ErrDeviceAddress},
		{"one address twice", []model.Device{office, double}, &read, ErrDeviceAddress},
		{"a stale reading", []model.Device{office, ops}, &stale, ErrDeviceChanged},
	} {
		if err := pg.SaveDevice(ctx, tc.entries, "", tc.read); !errors.Is(err, tc.refused) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.refused)
		}
	}
	if after := entries(); len(after) != len(before) || version() != read || after["FW-01@192.0.2.21"].IP != "192.0.2.21" {
		t.Fatalf("a refused save wrote something: %d entries, version %d", len(after), version())
	}
	controllers := func() string {
		t.Helper()
		var raw []byte
		if err := pg.pool.QueryRow(ctx, `SELECT value::text FROM settings WHERE section='access-points'`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var aps []model.AccessPoint
		if err := json.Unmarshal(raw, &aps); err != nil || len(aps) != 1 {
			t.Fatalf("access points: %s %v", raw, err)
		}
		return aps[0].Controller
	}

	// An access point registered with one of the addresses is the
	// device's, and stands in the way of the device going.
	if _, err := pg.pool.Exec(ctx, `INSERT INTO settings(section,value) VALUES('access-points','[{"name":"ap-1","controller":"FW-01@192.0.2.21","site":"hq","bssids":["00:00:00:00:00:01"]}]'::jsonb)`); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteDevice(ctx, "FW-01"); !errors.Is(err, ErrAPConflict) {
		t.Errorf("deleting a device an access point is registered with: %v", err)
	}

	// Said again with another address and one gone — the one the access
	// point was registered with: what stays is written as it was read,
	// keys included, and the access point is the device's.
	if err := pg.SaveDevice(ctx, []model.Device{office, third}, "", &read); err != nil {
		t.Fatal(err)
	}
	if got := entries(); len(got) != 3 || got["FW-01@192.0.2.21"].IP != "" || got["FW-01@2001:db8::20"].TacacsKey != "v6-tacacs" ||
		got["FW-01"].AddressDescription != "办公网 VDOM" {
		t.Fatalf("after one address came and one went: %+v", got)
	}
	if got := controllers(); got != "FW-01" {
		t.Errorf("access point registered with %q, want the device", got)
	}

	// The device's own address goes: the address left stands in its place
	// under the device's name, its keys with it — and the policies that
	// cited its entry by name cite the device.
	for _, p := range []model.Policy{
		{Name: "by-rule", Priority: 1, Enabled: true, Allow: true, Match: model.Match{Rules: []model.Condition{{Field: "devices", Values: []string{"FW-01@2001:db8::20", "core"}}}, Logic: "1"}},
		{Name: "as-stored-before", Priority: 2, Enabled: true, Allow: true, Match: model.Match{Devices: []string{"FW-01@2001:db8::20"}, Protocol: "tacacs"}},
		{Name: "scoped", Priority: 3, Enabled: true, Allow: true, Match: model.Match{TacacsDevices: []string{"FW-01@2001:db8::20"}, TacacsPlatform: "cisco"}},
		{Name: "other-rule", Priority: 4, Enabled: true, Allow: true, Match: model.Match{Rules: []model.Condition{{Field: "device_groups", Values: []string{"FW-01@2001:db8::20"}}}}},
	} {
		if err := pg.UpsertPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	moved := third
	moved.Name, moved.ParentDevice = "FW-01", ""
	read = version()
	if err := pg.SaveDevice(ctx, []model.Device{moved}, "FW-01@2001:db8::20", &read); err != nil {
		t.Fatal(err)
	}
	if got := entries(); len(got) != 2 || got["FW-01@2001:db8::20"].IP != "" || got["FW-01"].IP != "2001:db8::20" ||
		got["FW-01"].RadiusSecret != "v6-radius" || got["FW-01"].TacacsKey != "v6-tacacs" ||
		!slices.Equal(got["FW-01"].AuthProtocols, []string{"radius", "tacacs"}) {
		t.Fatalf("after the device's own address went: %+v", got)
	}
	cfg, _, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range cfg.Policies {
		switch p.Name {
		case "by-rule":
			if len(p.Match.Rules) != 1 || !slices.Equal(p.Match.Rules[0].Values, []string{"FW-01", "core"}) || p.Match.Logic != "1" {
				t.Errorf("policy by rule: %+v", p.Match)
			}
		case "as-stored-before":
			if !slices.Equal(p.Match.Devices, []string{"FW-01"}) || p.Match.Protocol != "tacacs" {
				t.Errorf("policy as stored before: %+v", p.Match)
			}
		case "scoped":
			if !slices.Equal(p.Match.TacacsDevices, []string{"FW-01"}) || p.Match.TacacsPlatform != "cisco" {
				t.Errorf("scoped policy: %+v", p.Match)
			}
		case "other-rule":
			if !slices.Equal(p.Match.Rules[0].Values, []string{"FW-01@2001:db8::20"}) {
				t.Errorf("a rule that names something else changed: %+v", p.Match)
			}
		}
	}
	// A refused save leaves the policies alone.
	both := model.Policy{Name: "both", Priority: 5, Enabled: true, Allow: true, Match: model.Match{Devices: []string{"FW-01", "lab"}}}
	if err := pg.UpsertPolicy(ctx, both); err != nil {
		t.Fatal(err)
	}
	if err := pg.SaveDevice(ctx, []model.Device{moved}, "lab", nil); !errors.Is(err, ErrDeviceExists) {
		t.Fatalf("making a device that stands: %v", err)
	}
	cfg, _, _ = pg.LoadConfig(ctx)
	for _, p := range cfg.Policies {
		if p.Name == "both" && !slices.Equal(p.Match.Devices, []string{"FW-01", "lab"}) {
			t.Errorf("a refused save rewrote a policy: %+v", p.Match)
		}
	}

	// A device goes with its addresses; one address goes alone.
	if _, err := pg.pool.Exec(ctx, `DELETE FROM settings WHERE section='access-points'`); err != nil {
		t.Fatal(err)
	}
	extra := model.Device{Name: "lab@10.9.0.1", ParentDevice: "lab", IP: "10.9.0.1", Site: "hq", Groups: []string{}}
	if err := pg.CreateDevice(ctx, extra); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteDevice(ctx, extra.Name); err != nil {
		t.Fatal(err)
	}
	if got := entries(); got["lab"].IP != "192.0.2.50" || len(got) != 2 {
		t.Fatalf("after one address went: %+v", got)
	}
	if err := pg.DeleteDevice(ctx, "FW-01"); err != nil {
		t.Fatal(err)
	}
	if got := entries(); len(got) != 1 {
		t.Fatalf("after the device went: %+v", got)
	}
	if err := pg.DeleteDevice(ctx, "FW-01"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleting what is gone: %v", err)
	}
}

func TestPGProtocolMFASnapshotAndRestore(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("test database required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)
	initial, version, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if initial.MFAProtocols.Effective("radius", "") != model.MFAEnrolled {
		t.Fatal("legacy default changed")
	}
	if err := pg.PutSetting(ctx, "mfa-protocols", []byte(`{"radius":"required","tacacs":"off"}`)); err != nil {
		t.Fatal(err)
	}
	backup, next, err := pg.LoadExportConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if next <= version || backup.MFAProtocols["radius"] != model.MFARequired {
		t.Fatal("new settings missing from export or version")
	}
	if err := pg.ImportConfig(ctx, initial); err != nil {
		t.Fatal(err)
	}
	if err := pg.ImportConfig(ctx, backup); err != nil {
		t.Fatal(err)
	}
	restored, _, err := pg.LoadConfig(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if restored.MFAProtocols["radius"] != model.MFARequired || restored.MFAProtocols["tacacs"] != model.MFAOff {
		t.Fatalf("restored settings: %v", restored.MFAProtocols)
	}
}

func TestConcurrentAdminChangesKeepLocalRecoveryAccount(t *testing.T) {
	pg, ctx := distTestStore(t)
	for _, name := range []string{"first", "second"} {
		if err := pg.EnsureAdmin(ctx, name, "saved-hash", "super_admin"); err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.EnsureExternalAdmin(ctx, "directory-admin", "super_admin"); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	go func() { <-start; results <- pg.UpsertAdminAccount(ctx, "first", "", "auditor") }()
	go func() { <-start; results <- pg.DeleteAdminAccount(ctx, "second") }()
	close(start)
	first, second := <-results, <-results
	if !(first == nil && errors.Is(second, ErrLastLocalAdmin) || second == nil && errors.Is(first, ErrLastLocalAdmin)) {
		t.Fatalf("concurrent changes: %v / %v", first, second)
	}
	acct, err := pg.LookupAdmin(ctx, "first")
	if err != nil || acct.Hash != "saved-hash" {
		t.Fatalf("existing password changed: %v", err)
	}
	if err := pg.EnsureExternalAdmin(ctx, "first", "operator"); err == nil {
		t.Fatal("local identity replaced")
	}
	if err := pg.UpsertAdminAccount(ctx, "directory-admin", "", "operator"); !errors.Is(err, ErrDirectoryAdmin) {
		t.Fatalf("directory role edit: %v", err)
	}
}
