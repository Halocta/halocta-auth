package policy

import (
	"maps"
	"slices"
	"strings"

	"halocta/internal/identity"
	"halocta/internal/model"
)

// The leading NUL cannot occur in a PostgreSQL text or JSONB group name.
// These membership keys exist only in the runtime snapshot, never in the
// editable directory map or a local account. The wire snapshot is JSON.
func directoryMembership(ref model.ADGroupRef) string {
	return "\x00ad-group\x00" + ref.Source + "\x00" + ref.DN
}

func validADGroup(ref model.ADGroupRef) bool {
	_, ok := identity.ADGroupFromDN(ref.DN)
	return ok && strings.TrimSpace(ref.Source) != "" && !strings.ContainsRune(ref.Source+ref.DN, 0)
}

// RuntimeADGroups lowers a directory condition to the membership operation
// supported by deployed site nodes. Each directory can issue only its own
// memberships. Rule positions and boolean expressions remain identical.
func RuntimeADGroups(cfg model.Config) model.Config {
	var sources map[string]*model.IdentitySource
	for i, p := range cfg.Policies {
		var rules []model.Condition
		for j, r := range p.Match.Rules {
			if r.Field != "ad_groups" {
				continue
			}
			if sources == nil {
				cfg.Policies = slices.Clone(cfg.Policies)
				cfg.IdentitySources = slices.Clone(cfg.IdentitySources)
				sources = make(map[string]*model.IdentitySource)
				for k := range cfg.IdentitySources {
					src := &cfg.IdentitySources[k]
					if src.Type == "ad" {
						sources[src.Name] = src
						src.GroupMap = maps.Clone(src.GroupMap)
					}
				}
			}
			if rules == nil {
				rules = slices.Clone(p.Match.Rules)
			}
			if len(r.ADGroups) == 0 || slices.ContainsFunc(r.ADGroups, func(ref model.ADGroupRef) bool { return !validADGroup(ref) }) {
				continue
			}
			var values []string
			for _, ref := range r.ADGroups {
				key := directoryMembership(ref)
				values = append(values, key)
				if src := sources[ref.Source]; src != nil {
					if src.GroupMap == nil {
						src.GroupMap = map[string][]string{}
					}
					if old := src.GroupMap[ref.DN]; !slices.Contains(old, key) {
						src.GroupMap[ref.DN] = append(slices.Clip(old), key)
					}
				}
			}
			rules[j] = model.Condition{Field: "user_groups", Values: values}
		}
		if rules != nil {
			cfg.Policies[i].Match.Rules = rules
		}
	}
	return cfg
}
