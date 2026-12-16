package adminapi

import (
	"maps"
	"slices"
	"strconv"
	"strings"

	"halocta/internal/model"
)

// The NAS consumes one unsigned value. A vendor template can override the
// profile default, including with zero. An empty list emits no attribute.
func validProfileTimeouts(attrs model.RadiusAttrs) bool {
	for _, values := range radiusTimeouts(&attrs) {
		if len(values) == 0 {
			continue
		}
		if len(values) != 1 {
			return false
		}
		if _, err := strconv.ParseUint(values[0], 10, 32); err != nil {
			return false
		}
	}
	return true
}

// Inline timeouts predate named profiles. Allow unrelated edits to those
// rules, but never introduce, copy, edit or reactivate a hidden timeout.
func preservesRuleTimeout(p model.Policy, stored []model.Policy) bool {
	next := radiusTimeouts(p.Outputs.Radius)
	if len(next) == 0 {
		return true
	}
	for _, prev := range stored {
		if prev.Name == p.Name && prev.Outputs.RadiusProfileRef == p.Outputs.RadiusProfileRef {
			return maps.EqualFunc(next, radiusTimeouts(prev.Outputs.Radius), slices.Equal[[]string])
		}
	}
	return false
}

// Keep the exact spelling and the vendor key so a change to one template
// cannot hide behind a matching default or another case variant.
type timeoutKey struct{ vendor, name string }

func radiusTimeouts(attrs *model.RadiusAttrs) map[timeoutKey][]string {
	if attrs == nil {
		return nil
	}
	out := make(map[timeoutKey][]string)
	if attrs.SessionTimeout != "" {
		out[timeoutKey{}] = []string{attrs.SessionTimeout}
	}
	for vendor, template := range attrs.VendorAttributes {
		for name, values := range template {
			if strings.EqualFold(name, "Session-Timeout") {
				out[timeoutKey{vendor, name}] = values
			}
		}
	}
	return out
}
