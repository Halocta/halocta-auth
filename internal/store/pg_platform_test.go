package store

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestPGDirectoryCompatibilityMigration(t *testing.T) {
	pg, ctx := distTestStore(t)
	if _, err := pg.pool.Exec(ctx, `INSERT INTO identity_sources(name,type,url,start_tls,servers,allow_insecure_bind) VALUES
 ('plain','ad','ldap://dc.example',false,'[{"name":"b","url":"ldap://b.example:389"}]',false),
 ('start','ldap','ldap://dc.example',true,'[]',true),
 ('mixed','ad','ldap://dc.example',false,'[{"name":"b","url":"ldaps://b.example:636"}]',true),
 ('secure','ad','ldaps://dc.example',false,'[]',false)`); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../deploy/postgres/schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, sql, ok := strings.Cut(string(raw), "-- LDAP endpoint transport compatibility for older node binaries.")
	if !ok {
		t.Fatal("migration missing")
	}
	sql, _, ok = strings.Cut(sql, "-- End LDAP endpoint transport compatibility.")
	if !ok {
		t.Fatal("incomplete migration")
	}
	before, err := pg.ConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := pg.pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
		current, err := pg.ConfigVersion(ctx)
		if err != nil || current != before+1 {
			t.Fatalf("migration run %d: version = %d, err = %v", i+1, current, err)
		}
	}
	var names []string
	if err := pg.pool.QueryRow(ctx, "SELECT array_agg(name ORDER BY name) FROM identity_sources WHERE allow_insecure_bind").Scan(&names); err != nil || !reflect.DeepEqual(names, []string{"plain"}) {
		t.Fatalf("older node compatibility flags = %v, error %v", names, err)
	}
}

func TestPGDirectoryTransportRoundTrip(t *testing.T) {
	pg, ctx := distTestStore(t)
	if _, err := pg.pool.Exec(ctx, "INSERT INTO identity_sources(name,type,url) VALUES ('office','ad','ldap://example.test')"); err != nil {
		t.Fatal(err)
	}
	cfg, before, err := pg.LoadConfig(ctx)
	if err != nil || len(cfg.IdentitySources) != 1 || !cfg.IdentitySources[0].AllowInsecureBind {
		t.Fatalf("legacy transport is missing from snapshot, or load failed: %v", err)
	}
	src := cfg.IdentitySources[0]
	src.AllowInsecureBind = false
	if err := pg.UpsertIdentitySource(ctx, src); err != nil {
		t.Fatal(err)
	}
	cfg, version, err := pg.LoadExportConfig(ctx)
	if err != nil || version != before+1 || !cfg.IdentitySources[0].AllowInsecureBind {
		t.Fatalf("authorization or version missing from export: version %d, error %v", version, err)
	}
	if err := pg.ImportConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = pg.LoadConfig(ctx)
	if err != nil || !cfg.IdentitySources[0].AllowInsecureBind {
		t.Fatalf("authorization lost on import: %v", err)
	}
	src.URL = "ldaps://example.test"
	src.AllowInsecureBind = true
	if err := pg.UpsertIdentitySource(ctx, src); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = pg.LoadConfig(ctx)
	if err != nil || cfg.IdentitySources[0].AllowInsecureBind {
		t.Fatalf("authorization survived return to LDAPS: %v", err)
	}
	stale := src
	stale.URL = "ldap://old.example.test"
	stale.AllowInsecureBind = true
	if err := pg.SaveIdentitySource(ctx, stale, &version); !errors.Is(err, ErrSourceOrderChanged) {
		t.Fatalf("stale update re-enabled plain LDAP: %v", err)
	}
}

// TestPGIdentitySourcesAndSequences: a source's servers are stored with
// it and come back whole; and a change to the sequences, or to a settings
// section engines read, is a configuration change — it advances the
// version, or engines go on serving the old one.
func TestPGIdentitySourcesAndSequences(t *testing.T) {
	pg, ctx := distTestStore(t)

	servers := []model.IdentityServer{
		{Name: "dc-sh", URL: "ldap://sh:389", Site: "site-sh"},
		{Name: "dc-bj", URL: "ldap://bj:389", Site: "site-bj"},
		{Name: "dc-dr", URL: "ldaps://dr:636"},
	}
	src := model.IdentitySource{Name: "ad-corp", Type: "ad", URL: "ldap://hq:389", BindDN: "cn=svc", BindPassword: "pw", BaseDN: "dc=hq",
		Servers: servers}
	if err := pg.UpsertIdentitySource(ctx, src); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := pg.LoadConfig(ctx)
	if err != nil || len(cfg.IdentitySources) != 1 {
		t.Fatalf("load = %d sources err = %v", len(cfg.IdentitySources), err)
	}
	got := cfg.IdentitySources[0]
	if !reflect.DeepEqual(got.Servers, servers) {
		t.Errorf("the servers came back as %+v, want %+v", got.Servers, servers)
	}
	// Saved without servers, it has none.
	src.Servers = nil
	if err := pg.UpsertIdentitySource(ctx, src); err != nil {
		t.Fatal(err)
	}
	if cfg, _, _ = pg.LoadConfig(ctx); len(cfg.IdentitySources[0].Servers) != 0 {
		t.Errorf("servers left after a save with none: %+v", cfg.IdentitySources[0].Servers)
	}

	version := func() int64 {
		v, _ := pg.ConfigVersion(ctx)
		return v
	}
	expect := func(what string, want int64) {
		t.Helper()
		if v := version(); v != want {
			t.Errorf("%s moved the configuration version to %d, want %d", what, v, want)
		}
	}
	before := version()
	if err := pg.UpsertIdentitySequence(ctx, model.IdentitySequence{Name: "default", Sources: []string{"ad-corp", "local"}}); err != nil {
		t.Fatal(err)
	}
	expect("saving a sequence", before+1)
	if err := pg.UpsertIdentitySequence(ctx, model.IdentitySequence{Name: "default", Sources: []string{"local"}}); err != nil {
		t.Fatal(err)
	}
	expect("changing a sequence", before+2)
	if cfg, _, _ = pg.LoadConfig(ctx); len(cfg.IdentitySequences) != 1 || len(cfg.IdentitySequences[0].Sources) != 1 {
		t.Errorf("sequences = %+v", cfg.IdentitySequences)
	}
	if err := pg.PutSetting(ctx, "identity", json.RawMessage(`{"default_sequence":"default"}`)); err != nil {
		t.Fatal(err)
	}
	expect("saving the settings section that names the active sequence", before+3)
	if cfg, _, _ = pg.LoadConfig(ctx); cfg.IdentityDefault != "default" {
		t.Errorf("active sequence = %q, want default", cfg.IdentityDefault)
	}
	if err := pg.DeleteIdentitySequence(ctx, "default"); !errors.Is(err, ErrActiveSequence) {
		t.Fatalf("active deletion = %v", err)
	}
	expect("refusing to delete an active sequence", before+3)
	if err := pg.PutSetting(ctx, "identity", json.RawMessage("{}")); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteIdentitySequence(ctx, "default"); err != nil {
		t.Fatal(err)
	}
	expect("deleting a sequence", before+5)
	if err := pg.DeleteIdentitySequence(ctx, "default"); !errors.Is(err, ErrNotFound) {
		t.Errorf("deleting what is not there = %v, want ErrNotFound", err)
	}
	expect("deleting what is not there", before+5)
}

func TestPGAtomicIdentityOrder(t *testing.T) {
	pg, ctx := distTestStore(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	version := func() int64 { t.Helper(); v, err := pg.ConfigVersion(ctx); must(err); return v }
	must(pg.UpsertIdentitySource(ctx, model.IdentitySource{Name: "ldap-a", Type: "ldap", URL: "ldap://localhost"}))
	must(pg.UpsertIdentitySequence(ctx, model.IdentitySequence{Name: "alternate", Sources: []string{"local"}}))
	must(pg.UpsertIdentitySequence(ctx, model.IdentitySequence{Name: "corporate", Description: "keep", Sources: []string{"local", "ldap-a"}}))
	must(pg.PutSetting(ctx, "identity", json.RawMessage(`{"default_sequence":"corporate","display":"keep"}`)))
	must(pg.UpsertIdentitySource(ctx, model.IdentitySource{Name: "site-only", Type: "ldap", URL: "ldap://localhost"}))
	must(pg.UpsertSite(ctx, Site{Name: "branch", Settings: json.RawMessage(`{"identity":{"chain":["site-only","local"]}}`)}))
	before := version()
	if err := pg.DeleteIdentitySource(ctx, "site-only"); !errors.Is(err, ErrSourceReferenced) {
		t.Fatalf("removed site source: %v", err)
	}
	if err := pg.PutSetting(ctx, "identity", json.RawMessage(`{"default_sequence":"missing"}`)); !errors.Is(err, ErrDefaultSequence) {
		t.Fatal(err)
	}
	if version() != before {
		t.Fatal("rejected settings changed version")
	}
	v := version()
	name, err := pg.SetIdentityOrder(ctx, v, "", []string{"ldap-a", "local"})
	must(err)
	if name != "corporate" || version() != v+1 {
		t.Fatalf("reorder saved %q, version %d", name, version())
	}
	cfg, _, err := pg.LoadConfig(ctx)
	must(err)
	if g := cfg.ActiveIdentitySequence(); g == nil || g.Description != "keep" || !reflect.DeepEqual(g.Sources, []string{"ldap-a", "local"}) || !reflect.DeepEqual(cfg.IdentitySequences[0].Sources, []string{"local"}) {
		t.Fatalf("saved sequences: %+v", cfg.IdentitySequences)
	}
	settings, err := pg.GetSetting(ctx, "identity")
	must(err)
	var record map[string]string
	must(json.Unmarshal(settings, &record))
	if record["display"] != "keep" {
		t.Fatal(record)
	}
	if err = pg.SaveIdentitySequence(ctx, model.IdentitySequence{Name: "corporate", Sources: []string{"local"}}, &v); !errors.Is(err, ErrSourceOrderChanged) {
		t.Fatalf("stale named sequence edit: %v", err)
	}
	if _, err = pg.SetIdentityOrder(ctx, v, "alternate", nil); !errors.Is(err, ErrSourceOrderChanged) {
		t.Fatal(err)
	}
	for _, invalid := range [][]string{nil, {"ldap-a", "ldap-a"}, {"missing"}} {
		if _, err = pg.SetIdentityOrder(ctx, v+1, "", invalid); !errors.Is(err, ErrSourceOrderInput) {
			t.Fatal(invalid, err)
		}
	}
	if err = pg.DeleteIdentitySource(ctx, "ldap-a"); !errors.Is(err, ErrSourceReferenced) {
		t.Fatal(err)
	}
	// Simulate a database rejection during the second write of a reorder.
	_, err = pg.pool.Exec(ctx, `ALTER TABLE settings ADD CONSTRAINT qa_reject_identity CHECK(section <> 'identity') NOT VALID`)
	must(err)
	if _, err = pg.SetIdentityOrder(ctx, v+1, "", []string{"local"}); err == nil {
		t.Fatal("expected settings write to fail")
	}
	cfg, _, err = pg.LoadConfig(ctx)
	must(err)
	if !reflect.DeepEqual(cfg.ActiveIdentitySequence().Sources, []string{"ldap-a", "local"}) || version() != v+1 {
		t.Fatal("partial save")
	}
	_, err = pg.pool.Exec(ctx, "ALTER TABLE settings DROP CONSTRAINT qa_reject_identity")
	must(err)
	done := make(chan error, 2)
	for _, seq := range []string{"alternate", "corporate"} {
		go func(n string) { _, e := pg.SetIdentityOrder(ctx, v+1, n, nil); done <- e }(seq)
	}
	first, second := <-done, <-done
	if (first == nil) == (second == nil) || (!errors.Is(first, ErrSourceOrderChanged) && !errors.Is(second, ErrSourceOrderChanged)) || version() != v+2 {
		t.Fatalf("concurrent results %v %v, version %d", first, second, version())
	}
}

func TestPGObjectWriteIntent(t *testing.T) {
	pg, ctx := distTestStore(t)
	create := pg.ObjectWriteContext(ctx, true)
	update := pg.ObjectWriteContext(ctx, false)
	done := make(chan error, 2)
	for _, desc := range []string{"first", "second"} {
		go func(label string) {
			done <- pg.UpsertCommandSet(create, model.CommandSet{Name: "qa-set", Description: label, DefaultAction: "deny"})
		}(desc)
	}
	a, b := <-done, <-done
	if (a == nil) == (b == nil) || (!errors.Is(a, ErrObjectExists) && !errors.Is(b, ErrObjectExists)) {
		t.Fatalf("concurrent creates %v %v", a, b)
	}
	if err := pg.DeleteCommandSet(ctx, "qa-set"); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertCommandSet(update, model.CommandSet{Name: "qa-set"}); !errors.Is(err, ErrObjectGone) {
		t.Fatalf("stale edit %v", err)
	}
	if err := pg.UpsertCommandSet(ctx, model.CommandSet{Name: "qa-set", DefaultAction: "deny"}); err != nil {
		t.Fatalf("legacy upsert %v", err)
	}
}
