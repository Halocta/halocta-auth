package snapshot

import (
	"context"
	"slices"
	"testing"
	"time"

	"halocta/internal/identity"
	"halocta/internal/identity/identitytest"
	"halocta/internal/model"
)

func TestPortalSponsorReload(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	cfg := model.Config{
		Portal: &model.PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "visitors", SponsorUsers: []string{"amy", "expired", "missing", "guest"}},
		Users:  []model.User{{Username: "amy"}, {Username: "expired", ExpiresAt: &past}, {Username: "guest", Groups: []string{"visitors"}}},
	}
	var m Manager
	if err := m.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	first := m.Get()
	if !slices.Equal(first.Portal.SponsorUsers, []string{"amy"}) || len(cfg.Portal.SponsorUsers) != 4 {
		t.Fatal("stale references were not filtered independently of the saved configuration")
	}
	cfg.Users[0].Disabled = true
	if err := m.Load(2, cfg); err != nil {
		t.Fatal(err)
	}
	if m.Get().Portal.HasSponsors() || m.Get().PortalVersion == first.PortalVersion || !first.Portal.HasSponsors() {
		t.Fatal("disable must invalidate approvals and replace the previous snapshot")
	}
	cfg.Users[0].Disabled = false
	cfg.Portal.SponsorUsers = []string{"amy"}
	cfg.Site = &model.SiteSettings{Identity: &model.SiteIdentity{Chain: []string{"corp"}}}
	cfg.IdentitySources = []model.IdentitySource{{Name: "corp", Type: "ad"}}
	next, err := Build(3, cfg)
	if err != nil || next.Portal.HasSponsors() {
		t.Fatal("directory-only site must not advertise local approvers", err)
	}
}

func sponsorConfig(t *testing.T) model.Config {
	t.Helper()
	return model.Config{
		IdentitySources: []model.IdentitySource{identitytest.SponsorAD(t)},
		Portal: &model.PortalSettings{
			GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "visitors",
			SponsorDirectory: []model.PortalSponsor{{Source: "corp", Principal: identitytest.SponsorSID}},
		},
	}
}

func TestPortalGuestApproversRemovedOnReload(t *testing.T) {
	cfg := sponsorConfig(t)
	cfg.Portal.SponsorGroup = "Guest" // Historical conflict on a custom visitor portal.
	cfg.Portal.SponsorNotification = "email"
	cfg.Portal.SponsorUsers = []string{"staff", "mixed", "other"}
	cfg.Portal.Portals = []model.PortalSettings{{
		PortalPath: "training", PortalName: "Training", GuestGroup: "trainees", Password: true,
	}}
	cfg.Users = []model.User{
		{Username: "staff"}, {Username: "mixed", Groups: []string{"staff", "Guest"}},
		{Username: "other", Groups: []string{"Trainees"}},
	}
	cfg.IdentitySources[0].DefaultGroups = []string{"staff", "guest"}
	if cfg.Portal.Validate() == nil {
		t.Fatal("legacy guest group could be reassigned")
	}
	snap, err := Build(2, cfg)
	if err != nil {
		t.Fatalf("legacy assignment stopped the whole reload: %v", err)
	}
	profiles := PortalNotificationProfiles(cfg)
	if len(profiles) != 1 {
		t.Fatalf("expected only the office mailing list, got %d", len(profiles))
	}
	for _, p := range []model.PortalSettings{*snap.Portal, profiles[0]} {
		if p.SponsorGroup != "" || !slices.Equal(p.SponsorUsers, []string{"staff"}) || len(p.SponsorDirectory) != 0 {
			t.Fatal("a guest remained eligible for approval or approval emails")
		}
	}
	cfg.Portal.SponsorGroup = "staff"
	cfg.IdentitySources[0].DefaultGroups = nil
	cfg.IdentitySources[0].GroupMap["CN=staff,DC=lab"] = []string{"staff", "Trainees"}
	snap, err = Build(3, cfg)
	if err != nil {
		t.Fatal(err)
	}
	u, verdict := snap.Directory.CheckSponsor(t.Context(), `corp\ray`, identitytest.SponsorPassword)
	if verdict != VerdictGranted || !slices.Contains(u.Groups, "Trainees") ||
		snap.Portal.AllowsSponsor(u.Username, u.Groups, u.Source, u.SID) {
		t.Fatal("live directory guest mapping did not override staff membership and explicit SID")
	}
}

func TestPortalDirectorySponsorLogin(t *testing.T) {
	ctx := context.Background()
	cfg := sponsorConfig(t)
	hash, err := identity.HashWith(identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}, "local-password")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Users = []model.User{{Username: "ray", Hash: hash}}
	snap, err := Build(1, cfg)
	if err != nil {
		t.Fatal(err)
	}
	d := snap.Directory
	// Active directory accounts without a platform limit are absent from a
	// normal site snapshot. Resolve the live SID, even without a managed MFA.
	if !snap.Portal.HasSponsors() {
		t.Fatal("the site did not advertise its directory sponsor")
	}
	for _, login := range []string{`corp\ray`, `corp\RAY`, "ray@lab.example", `corp\ray@lab.example`} {
		check := func(user Resolved, ok bool) {
			t.Helper()
			if !ok || user.Source != "corp" || user.SID != identitytest.SponsorSID || user.Username != "ray" ||
				!slices.Contains(user.Groups, "staff") || user.Local || user.MFASecret != "" {
				t.Fatalf("login %q did not resolve the verified directory principal", login)
			}
		}
		user, verdict := d.CheckSponsor(ctx, login, identitytest.SponsorPassword)
		check(user, verdict == VerdictGranted)
		check(d.LookupSponsor(ctx, login))
	}
	for _, login := range []string{"ray", `local\ray`} {
		user, result := d.CheckSponsor(ctx, login, "local-password")
		if result != VerdictGranted || !user.Local || user.Source != "local" || user.SID != "" || user.Username != "ray" {
			t.Fatal("the same-named local identity was confused with an AD principal")
		}
		if _, result := d.CheckSponsor(ctx, login, identitytest.SponsorPassword); result != VerdictRefused {
			t.Fatal("refused local password fell through to AD")
		}
	}
	for _, login := range []string{`missing\ray`, `\ray`, `corp\`, `corp\local\ray`, "ray@other.example"} {
		if _, result := d.CheckSponsor(ctx, login, identitytest.SponsorPassword); result != VerdictRefused {
			t.Fatalf("unexpected sponsor resolution of %q", login)
		}
		if _, ok := d.LookupSponsor(ctx, login); ok {
			t.Fatalf("unexpected sponsor lookup of %q", login)
		}
	}
	if _, result := d.CheckSponsor(ctx, `corp\ray`, "local-password"); result != VerdictRefused {
		t.Fatal("explicit directory login incorrectly fell back to local")
	}
	if user, result := d.Check(ctx, "ray@lab.example", identitytest.SponsorPassword); result != VerdictGranted || user.SID != "" {
		t.Fatal("sponsor settings changed the normal authentication path")
	}
}

func TestPortalDirectorySponsorReload(t *testing.T) {
	cfg := sponsorConfig(t)
	ctx := context.Background()
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	cfg.ManagedFactors = []model.ManagedFactor{{Source: "corp", Principal: identitytest.SponsorSID, Secret: "factor"}}
	cfg.DirectoryUsers = []model.DirectoryUser{{Source: "corp", Principal: identitytest.SponsorSID, ExpiresAt: &future}}
	var manager Manager
	load := func(version int64) *Snapshot {
		t.Helper()
		if err := manager.Load(version, cfg); err != nil {
			t.Fatal(err)
		}
		return manager.Get()
	}
	first := load(1)
	user, result := first.Directory.CheckSponsor(ctx, "ray", identitytest.SponsorPassword)
	review, ok := first.Directory.LookupSponsor(ctx, "ray")
	if result != VerdictGranted || !ok || user.MFASecret != "factor" || review.MFASecret != user.MFASecret ||
		user.SID != identitytest.SponsorSID || review.SID != user.SID || review.ExpiresAt == nil || !review.ExpiresAt.Equal(future) {
		t.Fatal("directory MFA or access policy was not checked against the live SID")
	}
	for i, disabled := range []bool{true, false} {
		limit := &cfg.DirectoryUsers[0]
		limit.Disabled = disabled
		if !disabled {
			limit.ExpiresAt = &past
		}
		snap := load(int64(i + 2))
		if snap.Portal.HasSponsors() || !first.Portal.HasSponsors() || snap.PortalVersion == first.PortalVersion {
			t.Fatal("stale approval should have been revoked on reload")
		}
		if _, result := snap.Directory.CheckSponsor(ctx, "ray", identitytest.SponsorPassword); result != VerdictRefused {
			t.Fatal("blocked account authenticated")
		}
		if _, ok := snap.Directory.LookupSponsor(ctx, "ray"); ok {
			t.Fatal("blocked account survived an approval recheck")
		}
	}
	cfg.DirectoryUsers = nil
	cfg.Site = &model.SiteSettings{Identity: &model.SiteIdentity{Chain: []string{"local"}}}
	local := load(4)
	if local.Portal.HasSponsors() {
		t.Fatal("an excluded directory was advertised as a sponsor source")
	}
	if _, result := local.Directory.CheckSponsor(ctx, `corp\ray`, identitytest.SponsorPassword); result != VerdictRefused {
		t.Fatal("source prefix bypassed the site's authentication chain")
	}
	cfg.Portal.SponsorDirectory[0].Principal = "S-1-5-21-100-200-300-1002"
	if first.Portal.SponsorDirectory[0].Principal != identitytest.SponsorSID {
		t.Fatal("the runtime sponsor list aliases the input configuration")
	}
}
