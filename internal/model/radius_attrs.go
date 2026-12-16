package model

import (
	"fmt"
	"regexp"
	"strings"
)

// RadiusVendorAttributes maps Device.Vendor (or "*" for the default) to
// FreeRADIUS dictionary names and their ordered values.
type RadiusVendorAttributes map[string]map[string][]string

var radiusAttributeName = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9-]*$`)

func (templates RadiusVendorAttributes) Validate() error {
	for vendor, attributes := range templates {
		if strings.TrimSpace(vendor) == "" {
			return fmt.Errorf("vendor template requires a device vendor or *")
		}
		seen := make(map[string]bool, len(attributes))
		for name, values := range attributes {
			lower := strings.ToLower(name)
			if !radiusAttributeName.MatchString(name) || reservedRadiusAttribute(name) || seen[lower] {
				return fmt.Errorf("invalid or reserved RADIUS attribute %q", name)
			}
			seen[lower] = true
			for _, value := range values {
				if len(value) > 253 || strings.ContainsRune(value, 0) {
					return fmt.Errorf("RADIUS attribute %q has a value too long or containing NUL", name)
				}
			}
		}
	}
	return nil
}

func reservedRadiusAttribute(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "user-name", "user-password", "chap-password", "chap-challenge", "state", "proxy-state",
		"message-authenticator", "reply-message", "vendor-specific", "packet-type", "auth-type", "post-auth-type":
		return true
	}
	for _, prefix := range []string{"eap-", "tls-", "ms-chap", "ms-mppe-", "free-radius-", "freeradius-", "attr-"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ForVendor applies overrides independent of the dictionary name casing.
func (templates RadiusVendorAttributes) ForVendor(vendor string) map[string][]string {
	if len(templates) == 0 {
		return nil
	}
	attributes := make(map[string][]string)
	for _, key := range []string{"*", vendor} {
		for name, values := range templates[key] {
			attributes[strings.ToLower(name)] = values
		}
	}
	return attributes
}
