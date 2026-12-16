package model

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
)

// EndpointGroup describes the group catalog. Membership is never inferred from
// a user's groups, the NAS or another endpoint with the same account.
type EndpointGroup struct {
	Name        string `json:"name"`
	Parent      string `json:"parent,omitempty"`
	Description string `json:"description,omitempty"`
}

func ValidEndpointGroupName(name string) bool {
	return name != "" && name == strings.TrimSpace(name) && strings.IndexFunc(name, unicode.IsControl) < 0
}

func (m Match) UsesEndpointGroups() bool {
	return len(m.EndpointGroups) > 0 || slices.ContainsFunc(m.Rules, func(r Condition) bool { return r.Field == "endpoint_groups" })
}

// Conditions returns a policy's rules in order, numbered from 1 by its
// Logic. A match stored the old way — one field per kind, every set field
// required — stands for one rule per set field. Should a match carry
// both, the fields come first and the explicit rules after, so neither
// can silently cancel the other.
func (m Match) Conditions() []Condition {
	var out []Condition
	for _, f := range []struct {
		name   string
		values []string
	}{
		{"usernames", m.Usernames},
		{"user_groups", m.UserGroups},
		{"devices", m.Devices},
		{"device_groups", m.DeviceGroups},
		{"device_ips", m.DeviceIPs},
		{"protocol", named(m.Protocol)},
		{"time_range", named(m.TimeRangeRef)},
	} {
		if len(f.values) > 0 {
			out = append(out, Condition{Field: f.name, Values: f.values})
		}
	}
	if m.Time != nil {
		out = append(out, Condition{Field: "time", Time: m.Time})
	}
	if len(m.EndpointGroups) != 0 {
		out = append(out, Condition{Field: "endpoint_groups", Values: m.EndpointGroups})
	}
	return append(out, m.Rules...)
}

// named wraps a single set value; an empty one is no rule.
func named(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

// ValidateEndpointGroups applies to disabled rules as well as active ones.
// An empty protocol is permitted because the entire expression is scoped to
// RADIUS at evaluation time, including branches of an OR.
func (m Match) ValidateEndpointGroups(exists func(string) bool) error {
	if !m.UsesEndpointGroups() {
		return nil
	}
	if m.Protocol != "" && m.Protocol != "radius" || m.TacacsPlatform != "" || len(m.TacacsDevices) > 0 {
		return fmt.Errorf("终端组条件仅适用于 RADIUS")
	}
	for _, rule := range m.Conditions() {
		switch rule.Field {
		case "protocol":
			if len(rule.Values) != 1 || rule.Values[0] != "radius" {
				return fmt.Errorf("终端组条件仅适用于 RADIUS")
			}
		case "endpoint_groups":
			if len(rule.Values) == 0 {
				return fmt.Errorf("请选择终端组")
			}
			for _, name := range rule.Values {
				if !ValidEndpointGroupName(name) || !exists(name) {
					return fmt.Errorf("终端组不存在或名称无效 %q", name)
				}
			}
		}
	}
	return nil
}

// NodeEndpointPolicies moves the original policies into a separate field for
// upgraded nodes. Old nodes ignore unknown flat fields and skip rules with
// unknown conditions. Either behavior can open access via a later permit.
//
// The supported AND/OR grammar is monotone. Replacing endpoint predicates by
// RADIUS (true within scope) can only widen a match. Deny that superset in the
// same priority slot and guard the entire expression against non-RADIUS use.
func (cfg *Config) NodeEndpointPolicies() []Policy {
	var original []Policy
	for i, p := range cfg.Policies {
		if !p.Match.UsesEndpointGroups() {
			continue
		}
		if original == nil {
			original = cfg.Policies
			cfg.Policies = slices.Clone(original)
		}
		rules := p.Match.Conditions()
		guard := 0
		for j, rule := range rules {
			if rule.Field == "endpoint_groups" {
				rules[j] = Condition{Field: "protocol", Values: []string{"radius"}}
				guard = j + 1
			}
		}
		logic := p.Match.Logic
		if strings.TrimSpace(logic) != "" {
			logic = fmt.Sprintf("(%s) and %d", logic, guard)
		}
		p.Match = Match{Rules: rules, Logic: logic}
		p.Allow, p.Outputs = false, Outputs{}
		cfg.Policies[i] = p
	}
	return original
}
