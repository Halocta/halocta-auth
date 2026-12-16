package policy

import (
	"fmt"
	"slices"
	"strings"

	"halocta/internal/model"
)

// Inventory vendor codes and the platform names stored on command sets use
// different spellings for some of the same operating systems.
func Platform(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "fortigate":
		return "fortinet"
	case "nxos":
		return "cisco-nxos"
	case "cisco-ios":
		return "cisco"
	case "huawei-vrp":
		return "huawei"
	case "junos":
		return "juniper"
	default:
		return strings.ToLower(strings.TrimSpace(value))
	}
}

// MatchesPlatform resolves inventory aliases and the explicit cross-platform scope.
func MatchesPlatform(scope, vendor string) bool {
	return scope == "" || scope == "any" || scope == Platform(vendor)
}

func ProfilePlatform(profile model.TacacsProfile, sets map[string]model.CommandSet) string {
	for _, a := range profile.Args {
		switch {
		case strings.HasPrefix(a, "admin_prof="):
			return "fortinet"
		case strings.HasPrefix(a, "nxos-role="):
			return "cisco-nxos"
		}
	}
	return Platform(sets[profile.CommandSet].Platform)
}

// A platform is a scope around the whole expression, including any OR.
// Expand it to a device-name condition understood by already enrolled nodes.
func scopeToInventory(p model.Policy, devices []model.Device) model.Policy {
	if p.Match.TacacsPlatform == "" && len(p.Match.TacacsDevices) == 0 {
		return p
	}
	var names []string
	for _, d := range devices {
		if d.Name != "" && MatchesPlatform(p.Match.TacacsPlatform, d.Vendor) && (len(p.Match.TacacsDevices) == 0 || slices.Contains(p.Match.TacacsDevices, d.Name)) {
			names = append(names, d.Name)
		}
	}
	count := len(Conditions(p.Match))
	if _, err := ParseLogic(p.Match.Logic, count); err != nil {
		// Keep the original invalid expression so both compilers reject it.
		p.Match.TacacsPlatform = ""
		p.Match.TacacsDevices = nil
		return p
	}
	target := model.Condition{Field: "devices", Values: names}
	if len(names) == 0 {
		// All scoped policies also require TACACS+. This contradiction encodes
		// an empty scope using conditions understood by older nodes.
		target = model.Condition{Field: "protocol", Values: []string{"radius"}}
	}
	guard := count + 1
	p.Match.Rules = append(slices.Clip(p.Match.Rules), target)
	if strings.TrimSpace(p.Match.Logic) != "" || p.Match.Protocol != "tacacs" {
		p.Match.Rules = append(p.Match.Rules, model.Condition{Field: "protocol", Values: []string{"tacacs"}})
		if strings.TrimSpace(p.Match.Logic) != "" {
			p.Match.Logic = fmt.Sprintf("(%s) and %d and %d", p.Match.Logic, guard, guard+1)
		}
	}
	p.Match.TacacsDevices = nil
	p.Match.TacacsPlatform = ""
	return p
}

func SitePlatformScopes(cfg model.Config) model.Config {
	if slices.ContainsFunc(cfg.Policies, func(p model.Policy) bool { return p.Match.TacacsPlatform != "" || len(p.Match.TacacsDevices) > 0 }) {
		cfg.Policies = slices.Clone(cfg.Policies)
		for i, p := range cfg.Policies {
			cfg.Policies[i] = scopeToInventory(p, cfg.Devices)
		}
	}
	return cfg
}
