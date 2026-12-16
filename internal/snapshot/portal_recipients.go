package snapshot

import (
	"slices"
	"time"

	"halocta/internal/model"
)

// PortalNotificationProfiles returns the named reviewers eligible at this
// particular site. Use the same local account and AD/SID checks as the
// protocol service, before looking up any email addresses.
func PortalNotificationProfiles(cfg model.Config) []model.PortalSettings {
	now := time.Now()
	enabled := func(v model.PortalSettings) bool {
		return v.SponsorNotification == "email" && v.OpenAt(now)
	}
	if cfg.Portal == nil || !cfg.Portal.AnyPortal(enabled) {
		return nil
	}
	root := runtimePortal(cfg.Portal, NewDirectory(cfg))
	var profiles []model.PortalSettings
	for _, profile := range append([]model.PortalSettings{*root}, root.Portals...) {
		if !enabled(profile) {
			continue
		}
		// A missing directory can leave a site with an empty effective
		// chain. Never distribute local addresses via a fallback chain.
		if id := siteIdentity(cfg); id != nil && len(id.Chain) > 0 && !slices.Contains(id.Chain, "local") {
			profile.SponsorUsers = nil
		}
		if len(profile.SponsorUsers)+len(profile.SponsorDirectory) > 0 {
			profile.Portals = nil
			profiles = append(profiles, profile)
		}
	}
	return profiles
}
