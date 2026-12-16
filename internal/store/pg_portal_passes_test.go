package store

import (
	"errors"
	"testing"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
)

func TestPortalPassSiteIsolation(t *testing.T) {
	pg, ctx := distTestStore(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, site := range []string{"east", "west"} {
		check(pg.UpsertSite(ctx, Site{Name: site}))
		for _, service := range []string{"radius", "tacacs"} {
			id := site + "-" + service
			services := []string{service}
			check(pg.CreateNode(ctx, Node{ID: id, Site: site, Services: services}, "setup-"+id, time.Now().Add(time.Hour)))
			check(pg.EnrollNode(ctx, id, "setup-"+id, "token-"+id, services, "test"))
		}
	}
	hash := func(password string) string {
		h, err := identity.HashWith(identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}, password)
		check(err)
		return h
	}
	p := model.PortalPass{Username: "visitor", Hash: hash("east-only"), Minutes: 30, ExpiresAt: time.Now().Add(time.Hour)}
	if err := pg.CreatePortalPass(ctx, "missing", p); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing site %v", err)
	}
	if _, err := pg.ListPortalPasses(ctx, "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("list missing site %v", err)
	}
	before, err := pg.ConfigVersion(ctx)
	check(err)
	check(pg.CreatePortalPass(ctx, "east", p))
	p.Hash = hash("west-only")
	if err := pg.CreatePortalPass(ctx, "east", p); !errors.Is(err, ErrPortalPassExists) {
		t.Fatalf("duplicate: %v", err)
	}
	check(pg.CreatePortalPass(ctx, "west", p))
	after, err := pg.ConfigVersion(ctx)
	check(err)
	if after != before+2 {
		t.Fatal("issuance must advance only successful writes")
	}
	meta, err := pg.ListPortalPasses(ctx, "east")
	check(err)
	if len(meta) != 1 || meta[0].Hash != "" || meta[0].Minutes != 30 || meta[0].Username != "visitor" {
		t.Fatal("invalid management view")
	}
	// Neither the ordinary login directory nor the exported config ever
	// contains a site-issued visitor account.
	cfg, _, err := pg.LoadExportConfig(ctx)
	check(err)
	if len(cfg.Users) != 0 || cfg.Site != nil {
		t.Fatal("visitor was exported as a user")
	}
	if _, err := pg.LookupAdmin(ctx, "visitor"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("guest in admin table: %v", err)
	}
	active := func(site, token, want string) {
		t.Helper()
		passes, err := pg.ActivePortalPasses(ctx, site, token)
		check(err)
		if want == "" {
			if len(passes) != 0 {
				t.Errorf("unexpected visitor credential for %s on %s", token, site)
			}
		} else if len(passes) != 1 || !identity.Verify(passes[0].Hash, want) {
			t.Errorf("wrong credential for %s on %s", token, site)
		}
	}
	active("east", "token-east-radius", "east-only")
	active("west", "token-west-radius", "west-only")
	active("east", "token-west-radius", "")
	active("east", "token-east-tacacs", "")
	active("east", "", "")
	check(pg.SetNodeDisabled(ctx, "east-radius", true))
	active("east", "token-east-radius", "")
	check(pg.SetNodeDisabled(ctx, "east-radius", false))
	_, err = pg.pool.Exec(ctx, `UPDATE site_portal_passes SET expires_at=now()-interval '1 second' WHERE site='east'`)
	check(err)
	active("east", "token-east-radius", "")
	meta, err = pg.ListPortalPasses(ctx, "east")
	check(err)
	if len(meta) != 1 {
		t.Fatal("expired account must remain revocable")
	}
	check(pg.RevokePortalPass(ctx, "east", "visitor"))
	if err := pg.RevokePortalPass(ctx, "east", "visitor"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	revoked, err := pg.ConfigVersion(ctx)
	check(err)
	if revoked != after+1 {
		t.Fatal("revocation must advance version")
	}
	active("east", "token-east-radius", "")
	active("west", "token-west-radius", "west-only")
	check(pg.DeleteSite(ctx, "west"))
	check(pg.UpsertSite(ctx, Site{Name: "west"}))
	meta, err = pg.ListPortalPasses(ctx, "west")
	check(err)
	if len(meta) != 0 {
		t.Fatal("recreated site inherited a pass")
	}
}
