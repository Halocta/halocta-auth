package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"halocta/internal/model"
)

const portalProfileUpgrade = "../../deploy/postgres/portal-profile-apps.sql"

func TestPortalProfileUpgradeMatchesSchema(t *testing.T) {
	migration, err := os.ReadFile(portalProfileUpgrade)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile("../../deploy/postgres/schema.sql")
	if err != nil || !bytes.Contains(schema, migration) {
		t.Fatal("standalone portal migration must also be included in schema.sql", err)
	}
}

func TestPGPortalProfileAppsUpgrade(t *testing.T) {
	pg, ctx := distTestStore(t)
	migration, err := os.ReadFile(portalProfileUpgrade)
	if err != nil {
		t.Fatal(err)
	}
	upgrade := func() {
		t.Helper()
		if _, err := pg.pool.Exec(ctx, string(migration)); err != nil {
			t.Fatal(err)
		}
	}
	version := func() int64 {
		t.Helper()
		v, err := pg.ConfigVersion(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	// Reconstruct an installation with only the old site-level table.
	if _, err := pg.pool.Exec(ctx, `DROP TABLE site_portal_profile_apps;
		INSERT INTO settings(section,value) VALUES ('portal','{"portals":[]}')`); err != nil {
		t.Fatal(err)
	}
	before := version()
	upgrade()
	if version() != before {
		t.Fatal("empty portal list changed the configuration")
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE settings SET value='{"description":"keep",
		"portals":[{"portal_name":"First","portal_path":"one"},{"portal_name":"Second","portal_path":"two","disabled":true}]}'
		WHERE section='portal'`); err != nil {
		t.Fatal(err)
	}
	app := model.PortalApp{Organization: "wwExample", ClientID: "1234"}
	for _, site := range []string{"east", "west"} {
		if err := pg.UpsertSite(ctx, Site{Name: site}); err != nil {
			t.Fatal(err)
		}
		app.Secret = site
		if err := pg.SavePortalApp(ctx, site, "wecom", app); err != nil {
			t.Fatal(err)
		}
	}
	before = version()
	upgrade()
	if version() != before+1 {
		t.Fatal("migration did not publish exactly one configuration change")
	}
	raw, err := pg.GetSetting(ctx, "portal")
	var portal model.PortalSettings
	if err != nil || json.Unmarshal(raw, &portal) != nil || portal.Description != "keep" ||
		len(portal.Portals) != 2 || !portal.Portals[1].Disabled || portal.AppScope != "" {
		t.Fatal("migration altered existing portal fields", err)
	}
	one, two := portal.Portals[0].AppScope, portal.Portals[1].AppScope
	if !model.ValidPortalAppScope(one) || !model.ValidPortalAppScope(two) || one == two {
		t.Fatal("each named portal needs a distinct scope")
	}
	for _, site := range []string{"east", "west"} {
		apps, err := pg.PortalProfileApps(ctx, site)
		if err != nil || len(apps) != 2 || apps[one+":wecom"].Secret != site || apps[two+":wecom"].Secret != site {
			t.Fatal("migration did not isolate site credentials", err)
		}
	}
	app.Secret = "updated"
	if err := pg.SavePortalProfileApp(ctx, "east", one, "wecom", app); err != nil {
		t.Fatal(err)
	}
	before = version()
	upgrade()
	apps, err := pg.PortalProfileApps(ctx, "east")
	if err != nil || version() != before || len(apps) != 2 || apps[one+":wecom"] != app || apps[two+":wecom"].Secret != "east" {
		t.Fatal("repeated migration reset credentials", err)
	}
	original, err := pg.PortalApps(ctx, "east")
	if err != nil || len(original) != 1 || original["wecom"].Secret != "east" {
		t.Fatal("named portal modified the default credentials", err)
	}
}

func TestPGPortalProfileAppsLifetime(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.UpsertSite(ctx, Site{Name: "office"}); err != nil {
		t.Fatal(err)
	}
	app := model.PortalApp{ClientID: "wx0123456789abcdef", Secret: "default"}
	if err := pg.SavePortalApp(ctx, "office", "wechat", app); err != nil {
		t.Fatal(err)
	}
	input := json.RawMessage(`{"portals":[{"portal_name":"First","portal_path":"one"}]}`)
	readScope := func(raw json.RawMessage, err error) string {
		t.Helper()
		var p model.PortalSettings
		if err != nil || json.Unmarshal(raw, &p) != nil || len(p.Portals) != 1 || !model.ValidPortalAppScope(p.Portals[0].AppScope) {
			t.Fatal("missing portal identity", err)
		}
		return p.Portals[0].AppScope
	}
	scope := readScope(pg.PutPortalSettings(ctx, input))
	if got := readScope(pg.GetSetting(ctx, "portal")); got != scope {
		t.Fatal("returned portal scope does not match persisted scope")
	}
	save := func() error { return pg.SavePortalProfileApp(ctx, "office", scope, "wechat", app) }
	app.Secret = ""
	if err := save(); !errors.Is(err, ErrPortalSecretRequired) {
		t.Fatal("new portal must not inherit a site secret", err)
	}
	app.Secret = "custom"
	if err := save(); err != nil {
		t.Fatal(err)
	}
	app.Secret = ""
	if err := save(); err != nil {
		t.Fatal("same application should preserve the secret", err)
	}
	app.ClientID = "wx1123456789abcdef"
	if err := save(); !errors.Is(err, ErrPortalSecretRequired) {
		t.Fatal("replacement AppID may not reuse an old secret", err)
	}
	if err := pg.PutSetting(ctx, "portal", input); err != nil {
		t.Fatal(err)
	}
	if got := readScope(pg.GetSetting(ctx, "portal")); got != scope {
		t.Fatal("old UI lost the app scope")
	}
	renamed := `{"portals":[{"portal_name":"Lobby","portal_path":"lobby","app_scope":"` + scope + `"}]}`
	if got := readScope(pg.MergeSetting(ctx, "portal", json.RawMessage(renamed))); got != scope {
		t.Fatal("changing name and URL must retain the portal's identity")
	}
	reuse := `{"portals":[{"portal_name":"New","portal_path":"lobby"},{"portal_name":"Original","portal_path":"older","app_scope":"` + scope + `"}]}`
	saved, err := pg.PutPortalSettings(ctx, json.RawMessage(reuse))
	var pair model.PortalSettings
	if err != nil || json.Unmarshal(saved, &pair) != nil || len(pair.Portals) != 2 ||
		pair.Portals[0].AppScope == scope || pair.Portals[1].AppScope != scope {
		t.Fatal("reusing the old URL while renaming a portal moved its secrets", err)
	}
	unknown := strings.Replace(renamed, scope, strings.Repeat("f", 32), 1)
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(unknown)); !errors.Is(err, ErrPortalAppScope) {
		t.Fatal("unrecognized application scope accepted", err)
	}
	if _, err := pg.pool.Exec(ctx, `UPDATE sites SET name='west' WHERE name='office'`); err != nil {
		t.Fatal(err)
	}
	if apps, err := pg.PortalProfileApps(ctx, "west"); err != nil || apps[scope+":wechat"].Secret != "custom" {
		t.Fatal("site or profile rename lost the application", err)
	}
	app.Secret = "changed"
	save = func() error { return pg.SavePortalProfileApp(ctx, "west", scope, "wechat", app) }
	done := make(chan error, 1)
	go func() { done <- save() }()
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil && !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := save(); !errors.Is(err, ErrNotFound) {
		t.Fatal("late write resurrected a deleted portal", err)
	}
	if err := pg.PutSetting(ctx, "portal", json.RawMessage(renamed)); !errors.Is(err, ErrPortalAppScope) {
		t.Fatal("deleted scope was reclaimed", err)
	}
	if got := readScope(pg.PutPortalSettings(ctx, input)); got == scope {
		t.Fatal("reusing a path reactivated old credentials")
	}
	if apps, err := pg.PortalProfileApps(ctx, "west"); err != nil || len(apps) != 0 {
		t.Fatal("deleted profile credentials survived", err)
	}
}

func TestPGPortalProfileAppsRestore(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.UpsertSite(ctx, Site{Name: "office"}); err != nil {
		t.Fatal(err)
	}
	const external = "abcdef0123456789abcdef0123456789"
	imported := model.Config{Portal: &model.PortalSettings{Portals: []model.PortalSettings{
		{PortalName: "First", PortalPath: "one", AppScope: external},
	}}}
	if err := pg.ImportConfig(ctx, imported); err != nil {
		t.Fatal(err)
	}
	exported, _, err := pg.LoadExportConfig(ctx)
	if err != nil || exported.Portal == nil || len(exported.Portal.Portals) != 1 {
		t.Fatal(err)
	}
	scope := exported.Portal.Portals[0].AppScope
	if !model.ValidPortalAppScope(scope) || scope == external || imported.Portal.Portals[0].AppScope != external {
		t.Fatal("an import must not claim an unknown ID or mutate the supplied configuration")
	}
	app := model.PortalApp{ClientID: "wx0123456789abcdef", Secret: "custom"}
	if err := pg.SavePortalProfileApp(ctx, "office", scope, "wechat", app); err != nil {
		t.Fatal(err)
	}
	if err := pg.ImportConfig(ctx, exported); err != nil {
		t.Fatal(err)
	}
	if apps, err := pg.PortalProfileApps(ctx, "office"); err != nil || apps[scope+":wechat"] != app {
		t.Fatal("restoring the same portal dropped its credentials", err)
	}
	if err := pg.ImportConfig(ctx, model.Config{}); err != nil {
		t.Fatal(err)
	}
	if apps, err := pg.PortalProfileApps(ctx, "office"); err != nil || len(apps) != 0 {
		t.Fatal("restore left orphaned credentials", err)
	}
}
