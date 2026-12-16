package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestPortalSponsorReferences(t *testing.T) {
	pg, ctx := distTestStore(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, err := pg.pool.Exec(ctx, `INSERT INTO admin_accounts(username,password_hash,role) VALUES('only-admin','test','admin')`)
	check(err)
	for _, u := range []model.User{
		{Username: "amy", Hash: "hidden-credential", Email: "private@example.test"},
		{Username: "disabled", Disabled: true},
		{Username: "expired"},
		{Username: "guest", Groups: []string{"visitors"}},
	} {
		check(pg.CreateUser(ctx, u))
	}
	past := time.Now().Add(-time.Hour)
	check(pg.SetDirectoryAccess(ctx, "local", "expired", nil, &past, true))
	check(pg.UpsertGroup(ctx, "user", GroupRecord{Name: "staff"}))
	put := func(name string) error {
		body, err := json.Marshal(model.PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "visitors", SponsorGroup: "staff", SponsorUsers: []string{name}})
		check(err)
		return pg.PutSetting(ctx, "portal", body)
	}
	for _, bad := range []string{"only-admin", "missing", "disabled", "expired", "guest", "AMY"} {
		if err := put(bad); !errors.Is(err, ErrPortalSponsor) {
			t.Errorf("saved %q: %v", bad, err)
		}
	}
	check(put("amy"))
	if _, err := pg.MergeSetting(ctx, "portal", json.RawMessage(`{"sponsor_users":["missing"]}`)); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("merged invalid sponsor: %v", err)
	}
	cfg, version, err := pg.LoadExportConfig(ctx)
	check(err)
	if cfg.Portal == nil || !cfg.Portal.AllowsSponsor("amy", nil, "local") {
		t.Fatal("approval list did not survive storage")
	}
	if err := pg.DeleteUser(ctx, "amy"); !errors.Is(err, ErrPortalSponsorInUse) {
		t.Fatalf("deleted selected user: %v", err)
	}
	if err := pg.DeleteGroup(ctx, "user", "staff"); !errors.Is(err, ErrPortalSponsorInUse) {
		t.Fatalf("deleted selected group: %v", err)
	}
	cfg.Portal.SponsorUsers = []string{"only-admin"}
	if err := pg.ImportConfig(ctx, cfg); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("imported invalid sponsor: %v", err)
	}
	cfg, after, err := pg.LoadExportConfig(ctx)
	check(err)
	if version != after || !cfg.Portal.AllowsSponsor("amy", nil, "local") {
		t.Fatal("rejected writes changed the active configuration")
	}
	check(pg.ImportConfig(ctx, cfg))
	disabled := true
	check(pg.SetDirectoryAccess(ctx, "local", "amy", &disabled, nil, false))
	if err := put("amy"); !errors.Is(err, ErrPortalSponsor) {
		t.Fatal("accepted a newly disabled user")
	}
	check(pg.PutSetting(ctx, "portal", json.RawMessage(`{}`)))
	check(pg.DeleteUser(ctx, "amy"))
	check(pg.DeleteGroup(ctx, "user", "staff"))
	check(pg.CreateUser(ctx, model.User{Username: "amy"}))
	updated, _, err := pg.LoadConfig(ctx)
	check(err)
	if updated.Portal != nil && updated.Portal.AllowsSponsor("amy", nil, "local") {
		t.Fatal("reused username inherited the approval grant")
	}
}

func TestPortalSponsorDirectoryReferences(t *testing.T) {
	pg, ctx := distTestStore(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	src := model.IdentitySource{Name: "corp", Type: "ad", URL: "ldaps://corp.example.test"}
	check(pg.UpsertIdentitySource(ctx, src))
	u := MFAIdentity{Source: src.Name, Principal: "S-1-5-21-100", Username: "amy"}
	put := func(source string) error {
		body, err := json.Marshal(model.PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "visitors",
			SponsorDirectory: []model.PortalSponsor{{Source: source, Principal: u.Principal}}})
		check(err)
		return pg.PutSetting(ctx, "portal", body)
	}
	if err := put(src.Name); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("accepted an unregistered SID: %v", err)
	}
	check(pg.ImportDirectoryUser(ctx, u, "amy@example.test"))
	if err := put("other"); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("accepted a SID from another source: %v", err)
	}
	src.DefaultGroups = []string{"visitors"}
	check(pg.UpsertIdentitySource(ctx, src))
	if err := put(src.Name); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("accepted a guest: %v", err)
	}
	src.DefaultGroups = nil
	check(pg.UpsertIdentitySource(ctx, src))
	check(put(src.Name))
	if err := pg.DeleteIdentitySource(ctx, src.Name); !errors.Is(err, ErrPortalSponsorInUse) {
		t.Fatalf("deleted a source with an active grant: %v", err)
	}
	for _, change := range []model.IdentitySource{
		{Name: src.Name, Type: "ldap", URL: src.URL},
		{Name: src.Name, Type: "ad", URL: src.URL, DefaultGroups: []string{"visitors"}},
	} {
		if err := pg.UpsertIdentitySource(ctx, change); !errors.Is(err, ErrPortalSponsorInUse) {
			t.Fatalf("invalidated a selected employee: %v", err)
		}
	}
	u.Username = "renamed"
	check(pg.ImportDirectoryUser(ctx, u, "renamed@example.test"))
	cfg, _, err := pg.LoadExportConfig(ctx)
	check(err)
	if len(cfg.Users) != 0 || len(cfg.DirectoryUsers) != 1 || cfg.Portal == nil ||
		!cfg.Portal.AllowsSponsor(u.Username, nil, src.Name, u.Principal) {
		t.Fatal("directory-only approval did not survive a rename and export")
	}
	// Restore into a system with no previously imported users.
	check(pg.PutSetting(ctx, "portal", json.RawMessage(`{}`)))
	check(pg.DeleteIdentitySource(ctx, src.Name))
	check(pg.ImportConfig(ctx, cfg))
	current, version, err := pg.LoadConfig(ctx)
	check(err)
	if current.Portal == nil || !current.Portal.AllowsSponsor(u.Username, nil, src.Name, u.Principal) ||
		len(current.DirectoryUsers) != 0 {
		t.Fatal("restore must retain the grant without distributing unrestricted directory records")
	}
	cfg.DirectoryUsers[0].Disabled = true
	if err := pg.ImportConfig(ctx, cfg); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("restored a grant to a disabled account: %v", err)
	}
	cfg.DirectoryUsers[0].Disabled = false
	cfg.Portal.SponsorDirectory[0].Principal = "S-1-5-21-101"
	if err := pg.ImportConfig(ctx, cfg); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("restored an orphan grant: %v", err)
	}
	cfg, after, err := pg.LoadExportConfig(ctx)
	check(err)
	if version != after || cfg.DirectoryUsers[0].Disabled || !cfg.Portal.AllowsSponsor(u.Username, nil, src.Name, u.Principal) {
		t.Fatal("invalid import modified the effective directory or portal")
	}
	disabled := true
	check(pg.SetDirectoryAccess(ctx, src.Name, u.Principal, &disabled, nil, false))
	if err := put(src.Name); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("accepted a disabled account: %v", err)
	}
	disabled = false
	past := time.Now().Add(-time.Hour)
	check(pg.SetDirectoryAccess(ctx, src.Name, u.Principal, &disabled, &past, true))
	if err := put(src.Name); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("accepted an expired account: %v", err)
	}
	check(pg.PutSetting(ctx, "portal", json.RawMessage(`{}`)))
	check(pg.DeleteIdentitySource(ctx, src.Name))
}

func TestPortalGuestReferencesAndRecipients(t *testing.T) {
	pg, ctx := distTestStore(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, user := range []model.User{
		{Username: "member", Groups: []string{"staff"}, Email: "staff@example.test"},
		{Username: "mixed", Groups: []string{"staff", " Guest "}, Email: "mixed@example.test"},
		{Username: "other", Groups: []string{"TRAINING"}, Email: "other@example.test"},
	} {
		must(pg.CreateUser(ctx, user))
	}
	src := model.IdentitySource{Name: "corp", Type: "ad", URL: "ldaps://corp.example.test", DefaultGroups: []string{"staff", "training"}}
	must(pg.UpsertIdentitySource(ctx, src))
	u := MFAIdentity{Source: src.Name, Principal: "S-1-5-21-100", Username: "reviewer", DirectoryEmail: "ad@example.test"}
	must(pg.ImportDirectoryUser(ctx, u, "reviewer@example.test"))
	root := model.PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", Password: true, GuestGroup: "training",
		Portals: []model.PortalSettings{{
			PortalName: "Office", PortalPath: "office", GuestGroup: "visitors", GuestRegistration: "approval", SponsorNotification: "email",
			SponsorUsers: []string{"member", "mixed", "other"}, SponsorDirectory: []model.PortalSponsor{{Source: u.Source, Principal: u.Principal}},
		}},
	}
	put := func() error {
		body, err := json.Marshal(root)
		must(err)
		return pg.PutSetting(ctx, "portal", body)
	}
	recipients, err := pg.PortalRecipients(ctx, root.WithSponsorScope().Portals[0])
	must(err)
	if len(recipients) != 1 || recipients[0].Principal != "member" {
		t.Fatal("mail recipients included guests or omitted eligible staff")
	}
	p := &root.Portals[0]
	p.SponsorUsers = []string{"member"}
	if err := put(); !errors.Is(err, ErrPortalSponsor) {
		t.Fatalf("directory default guest group ignored: %v", err)
	}
	src.DefaultGroups = []string{"staff"}
	must(pg.UpsertIdentitySource(ctx, src))
	for _, guest := range []string{"mixed", "other"} {
		p.SponsorUsers = []string{"member", guest}
		if err := put(); !errors.Is(err, ErrPortalSponsor) {
			t.Fatalf("saved guest %q alongside an employee: %v", guest, err)
		}
	}
	p.SponsorUsers = []string{"member"}
	must(put())
	for _, guest := range []string{"guest", "Training"} {
		src.DefaultGroups = []string{guest}
		if err := pg.UpsertIdentitySource(ctx, src); !errors.Is(err, ErrPortalSponsorInUse) {
			t.Errorf("made existing directory reviewers guests: %v", err)
		}
	}
}

func TestPortalLoginGroupReferences(t *testing.T) {
	pg, ctx := distTestStore(t)
	const portal = `{"password":true,"portals":[{"portal_name":"Visitors","portal_path":"visitors","password":true,"login_groups":["training"]}]}`
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(portal)); !errors.Is(err, ErrPortalLoginGroup) {
		t.Fatalf("missing login group was accepted: %v", err)
	}
	if err := pg.UpsertGroup(ctx, "user", GroupRecord{Name: "training"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(portal)); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteGroup(ctx, "user", "training"); !errors.Is(err, ErrPortalSponsorInUse) {
		t.Fatalf("deleted a login group in use: %v", err)
	}
	cfg, _, err := pg.LoadExportConfig(ctx)
	if err != nil || cfg.Portal == nil || len(cfg.Portal.Portals) != 1 || len(cfg.Portal.Portals[0].LoginGroups) != 1 {
		t.Fatalf("lost login group during export: %v", err)
	}
	cfg.Portal.Portals[0].LoginGroups[0] = "unknown"
	if err := pg.ImportConfig(ctx, cfg); !errors.Is(err, ErrPortalLoginGroup) {
		t.Fatalf("import accepted an unknown login group: %v", err)
	}
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteGroup(ctx, "user", "training"); err != nil {
		t.Fatal(err)
	}
}

func TestPortalGuestGroupReferences(t *testing.T) {
	pg, ctx := distTestStore(t)
	for _, name := range []string{"lobby-guests", "classroom-guests"} {
		if err := pg.UpsertGroup(ctx, "user", GroupRecord{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	const portal = `{"gateway_enabled":true,"gateway_group":"edge","guest_group":"lobby-guests","guest_registration":"self","portals":[{"portal_name":"Classroom","portal_path":"classroom","guest_group":"classroom-guests","guest_registration":"self"}]}`
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(portal)); err != nil {
		t.Fatal(err)
	}
	version, err := pg.ConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lobby-guests", "classroom-guests"} {
		if err := pg.DeleteGroup(ctx, "user", name); !errors.Is(err, ErrPortalSponsorInUse) {
			t.Errorf("deleted guest authorization group %q: %v", name, err)
		}
	}
	if after, err := pg.ConfigVersion(ctx); err != nil || after != version {
		t.Fatalf("rejected deletions changed configuration version from %d to %d: %v", version, after, err)
	}
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"lobby-guests", "classroom-guests"} {
		if err := pg.DeleteGroup(ctx, "user", name); err != nil {
			t.Fatalf("could not remove unreferenced group: %v", err)
		}
	}
}

func TestPortalDirectoryRecipientEmailVersion(t *testing.T) {
	pg, ctx := distTestStore(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	user := MFAIdentity{Source: "corp", Principal: "S-1-5-21-100", Username: "reviewer", DirectoryEmail: "before@example.test"}
	must(pg.UpsertIdentitySource(ctx, model.IdentitySource{Name: user.Source, Type: "ad", URL: "ldaps://corp.example.test"}))
	must(pg.ImportDirectoryUser(ctx, user, "reviewer@example.test"))
	future := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	must(pg.SetDirectoryAccess(ctx, user.Source, user.Principal, nil, &future, true))
	p := model.PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "visitors", GuestRegistration: "approval", SponsorNotification: "email",
		SponsorDirectory: []model.PortalSponsor{{Source: user.Source, Principal: user.Principal}}}
	body, err := json.Marshal(p)
	must(err)
	must(pg.PutSetting(ctx, "portal", body))
	before, err := pg.ConfigVersion(ctx)
	must(err)
	const updated = "after@example.test"
	must(pg.SetDirectoryEmail(ctx, user.Source, user.Principal, updated, true))
	after, err := pg.ConfigVersion(ctx)
	must(err)
	if after != before+1 {
		t.Errorf("a node polling version %d cannot pick up the new address at version %d", before, after)
	}
	to, err := pg.PortalRecipients(ctx, p)
	must(err)
	if len(to) != 1 || to[0].Address != updated || to[0].ExpiresAt == nil || !to[0].ExpiresAt.Equal(future) {
		t.Fatal("recipient address or expiry was not preserved")
	}
	if err := pg.SetDirectoryEmail(ctx, user.Source, "missing", updated, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing account: %v", err)
	}
	if version, err := pg.ConfigVersion(ctx); err != nil || version != after {
		t.Fatal("failed write moved the configuration version")
	}
	must(pg.SetDirectoryEmail(ctx, user.Source, user.Principal, "", false))
	to, err = pg.PortalRecipients(ctx, p)
	must(err)
	if len(to) > 0 {
		t.Fatal("cleared recipient still received notifications")
	}
}
