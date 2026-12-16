package store

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"halocta/internal/model"
)

// Disconnected second site must not allow publishing a replacement before the
// first credential is retired at both running verifiers.
func TestPGMFARotation(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	ctx := context.Background()
	p, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	applySchema(t, ctx, p)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = p.pool.Exec(ctx, `INSERT INTO users(username,password_hash) VALUES('ray','x');
 INSERT INTO sites(name) VALUES ('one'),('two');
 INSERT INTO nodes(id,name,site,services,token_hash) VALUES ('1','one','one','{radius}','one'),('2','two','two','{radius}','two')`)
	check(err)
	a := MFAIdentity{Source: "local", Principal: "ray", Username: "ray"}
	invite, session := []byte("invitation"), []byte("session")
	check(p.MFAInvite(ctx, a, invite, false))
	check(p.MFABegin(ctx, a, invite, session, "", "server part"))
	if err := p.MFABegin(ctx, a, invite, session, "", "server part"); !errors.Is(err, ErrMFAState) {
		t.Fatal("invitation reused")
	}
	check(p.MFACancel(ctx, session))
	if err := p.MFAConfirm(ctx, session, "cancelled"); !errors.Is(err, ErrMFAState) {
		t.Fatal("cancelled session accepted")
	}
	check(p.MFAInvite(ctx, a, invite, false))
	check(p.MFABegin(ctx, a, invite, session, "", "new server part"))
	check(p.MFAConfirm(ctx, session, "first"))
	if err := p.MFAConfirm(ctx, session, "another"); !errors.Is(err, ErrMFAState) {
		t.Fatal("double confirm succeeded")
	}
	acknowledge := func(id string) {
		v, err := p.ConfigVersion(ctx)
		check(err)
		check(p.NodeHeartbeat(ctx, id, NodeStatus{ConfigVersion: v, ServiceStatus: map[string]ServiceStatus{"radius": {Reporting: true, MFAVersion: v}}}))
	}
	advance := func(want bool) {
		t.Helper()
		changed, err := p.MFAAdvance(ctx)
		check(err)
		if changed != want {
			t.Fatalf("advanced=%v, want %v", changed, want)
		}
	}
	secret := func(want string) {
		t.Helper()
		cfg, _, err := p.LoadConfig(ctx)
		check(err)
		if len(cfg.ManagedFactors) != 1 || cfg.ManagedFactors[0].Secret != want {
			t.Fatal("unexpected published factor")
		}
	}
	ready := func(want bool) {
		t.Helper()
		got, err := p.MFAReady(ctx, session)
		check(err)
		if got != want {
			t.Fatalf("confirmed session ready=%v, want %v", got, want)
		}
	}
	ready(false)
	acknowledge("1")
	advance(false)
	acknowledge("2")
	advance(true)
	secret("first")
	ready(false)
	acknowledge("1")
	ready(false)
	acknowledge("2")
	ready(true)
	oldSession := session
	session = []byte("replacement-session")
	check(p.MFABegin(ctx, a, nil, session, "first", "server part"))
	check(p.MFAConfirm(ctx, session, "replacement"))
	if _, err := p.MFAReady(ctx, oldSession); err == nil {
		t.Fatal("old session can read replacement result")
	}
	ready(false)
	acknowledge("1")
	advance(false)
	secret("first")
	acknowledge("2")
	advance(true)
	secret("")
	acknowledge("1")
	advance(false)
	acknowledge("2")
	advance(true)
	secret("replacement")
	cfg, _, err := p.LoadConfig(ctx)
	check(err)
	cfg.ManagedFactors = []model.ManagedFactor{{Source: "local", Principal: "ray", Secret: "must never import"}}
	check(p.ImportConfig(ctx, cfg))
	secret("replacement")
	check(p.MFAInvite(ctx, a, invite, true))
	if _, err := p.MFAReady(ctx, session); err == nil {
		t.Fatal("old session can read new invitation result")
	}
	secret("")
}

func TestPGDirectoryImportDoesNotEnroll(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	ctx := context.Background()
	p, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	applySchema(t, ctx, p)
	_, err = p.pool.Exec(ctx, `INSERT INTO users(username,password_hash) VALUES('ray','x');
 INSERT INTO identity_sources(name,type,url) VALUES ('ad','ad','ldap://example.test')`)
	if err != nil {
		t.Fatal(err)
	}
	a := MFAIdentity{Source: "ad", Principal: "S-1-5-21-100", Username: "ray", DirectoryEmail: "ray@ad.example"}
	for range 2 {
		if err := p.ImportDirectoryUser(ctx, a, "ray@example.test"); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := p.DirectoryEmail(ctx, a.Source, a.Principal); err != nil || got != a.DirectoryEmail {
		t.Fatalf("AD email import: %q, %v", got, err)
	}
	if err := p.SetDirectoryEmail(ctx, a.Source, a.Principal, "manual@example.test", true); err != nil {
		t.Fatal(err)
	}
	a.DirectoryEmail = "new@ad.example"
	if err := p.ImportDirectoryUser(ctx, a, "ray@example.test"); err != nil {
		t.Fatal(err)
	}
	if got, err := p.DirectoryEmail(ctx, a.Source, a.Principal); err != nil || got != "manual@example.test" {
		t.Fatalf("AD import replaced manual email: %q, %v", got, err)
	}
	cfg, _, err := p.LoadConfig(ctx)
	if err != nil || len(cfg.ManagedFactors) != 0 || len(cfg.Users) != 1 {
		t.Fatalf("unexpected configuration after import: %v", err)
	}
	backup, _, err := p.LoadExportConfig(ctx)
	if err != nil || len(backup.DirectoryUsers) != 1 || len(cfg.DirectoryUsers) != 0 {
		t.Fatalf("wrong export: %v", err)
	}
	if _, err = p.pool.Exec(ctx, "DELETE FROM directory_users"); err != nil {
		t.Fatal(err)
	}
	cfg = backup
	if err := p.ImportConfig(ctx, cfg); err != nil {
		t.Fatal(err)
	}
	checkList := func(phase string) {
		t.Helper()
		rows, err := p.MFAList(ctx)
		if err != nil || len(rows) != 1 || rows[0].Phase != phase || rows[0].Principal != a.Principal || rows[0].LoginName != "ray@example.test" || !rows[0].EmailManual || rows[0].Email != "manual@example.test" {
			t.Fatalf("unexpected directory rows: %+v, %v", rows, err)
		}
	}
	end := time.Now().UTC().Truncate(time.Second)
	disabled := true
	if err := p.SetDirectoryAccess(ctx, a.Source, a.Principal, &disabled, nil, false); err != nil {
		t.Fatal(err)
	}
	if err := p.SetDirectoryAccess(ctx, a.Source, a.Principal, nil, &end, true); err != nil {
		t.Fatal(err)
	}
	runtime, _, err := p.LoadConfig(ctx)
	if err != nil || len(runtime.DirectoryUsers) != 1 || !runtime.DirectoryUsers[0].Disabled || runtime.DirectoryUsers[0].ExpiresAt == nil || !runtime.DirectoryUsers[0].ExpiresAt.Equal(end) {
		t.Fatalf("restriction missing from runtime config: %v", err)
	}
	disabled = false
	if err := p.SetDirectoryAccess(ctx, a.Source, a.Principal, &disabled, nil, false); err != nil {
		t.Fatal(err)
	}
	runtime, _, err = p.LoadConfig(ctx)
	if err != nil || len(runtime.DirectoryUsers) != 1 || runtime.DirectoryUsers[0].Disabled || runtime.DirectoryUsers[0].ExpiresAt == nil || !runtime.DirectoryUsers[0].ExpiresAt.Equal(end) {
		t.Fatal("status update overwrote expiry", err)
	}
	if err := p.SetDirectoryAccess(ctx, a.Source, a.Principal, nil, nil, true); err != nil {
		t.Fatal(err)
	}
	checkList("unbound")
	invite := []byte("directory invitation")
	if err := p.MFAInvite(ctx, a, invite, false); err != nil {
		t.Fatal(err)
	}
	checkList("waiting")
	identity, err := p.MFAInviteIdentity(ctx, invite)
	if err != nil || identity.Username != "ray@example.test" || identity.Principal != a.Principal {
		t.Fatalf("wrong enrollment identity: %+v, %v", identity, err)
	}
}

func TestPGMFARevoke(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires a disposable PostgreSQL database")
	}
	ctx := context.Background()
	p, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	applySchema(t, ctx, p)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err = p.pool.Exec(ctx, `INSERT INTO users(username,password_hash,mfa_secret,disabled) VALUES('legacy','x','legacy-seed',true);
INSERT INTO identity_sources(name,type,url) VALUES('ad','ad','ldap://test');
INSERT INTO mfa_accounts(source,principal,username,directory_source,phase,active_secret,revision) VALUES('ad','S-100','legacy','ad','active','old',1)`)
	check(err)
	a := MFAIdentity{Source: "ad", Principal: "S-100", Username: "legacy"}
	session := []byte("old-session")
	check(p.MFABegin(ctx, a, nil, session, "old", "part"))
	check(p.MFARevoke(ctx, "local", "legacy", 0))
	check(p.MFARevoke(ctx, "ad", "S-100", 1))
	if err := p.MFAConfirm(ctx, session, "bad"); !errors.Is(err, ErrMFAState) {
		t.Fatal("revoked enrollment session remained usable", err)
	}
	cfg, _, err := p.LoadConfig(ctx)
	check(err)
	if len(cfg.ManagedFactors) != 2 || len(cfg.Users) != 1 || !cfg.Users[0].Disabled || cfg.Users[0].MFASecret != "" {
		t.Fatal("missing managed factor or changed account state")
	}
	for _, f := range cfg.ManagedFactors {
		if f.Secret != "" {
			t.Fatal("revoked secret still present")
		}
	}
	accounts, err := p.MFAList(ctx)
	check(err)
	for _, account := range accounts {
		if account.Phase != "revoked" {
			t.Fatal("unexpected state", account.Phase)
		}
	}
	check(p.MFAInvite(ctx, a, []byte("new"), false))
	if err := p.MFARevoke(ctx, "ad", "S-100", 1); !errors.Is(err, ErrMFAState) {
		t.Fatal("stale action affected new enrollment", err)
	}
	items, err := p.MFAList(ctx)
	check(err)
	for _, item := range items {
		if item.Source == "ad" {
			check(p.MFARevoke(ctx, "ad", "S-100", item.Revision))
		}
	}
	if _, err := p.MFAInviteIdentity(ctx, []byte("new")); err == nil {
		t.Fatal("revoked invitation still usable")
	}
}
