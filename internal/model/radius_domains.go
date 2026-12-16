package model

import (
	"fmt"
	"regexp"
	"strings"
)

type RadiusDomain struct {
	Realm   string `json:"realm"`
	Domain  string `json:"domain"`
	Source  string `json:"source"`
	Join    string `json:"join"`
	Default bool   `json:"default,omitempty"`
}

var dnsLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
var memberID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

func ValidateRadiusDomains(routes []RadiusDomain) error {
	seen := map[string]int{}
	hasDefault := false
	for i, r := range routes {
		if r.Source == "" || !memberID.MatchString(r.Join) || !dnsLabel.MatchString(r.Domain) || len(r.Domain) > 15 || len(r.Realm) > 253 {
			return fmt.Errorf("RADIUS domain %d: invalid AD source, NetBIOS domain or join point ID", i+1)
		}
		for _, label := range strings.Split(r.Realm, ".") {
			if !dnsLabel.MatchString(label) {
				return fmt.Errorf("invalid DNS realm %q", r.Realm)
			}
		}
		for _, key := range []string{r.Realm, r.Domain} {
			k := strings.ToLower(key)
			if j, ok := seen[k]; ok && j != i {
				return fmt.Errorf("RADIUS domain %q is configured more than once", key)
			}
			seen[k] = i
		}
		if r.Default && hasDefault {
			return fmt.Errorf("choose only one default RADIUS domain")
		}
		hasDefault = hasDefault || r.Default
	}
	return nil
}

// RouteRadiusName separates the wire identity used in the challenge hash
// from the domain selector. A UPN remains intact for AD's UPN lookup.
func RouteRadiusName(routes []RadiusDomain, name string) (RadiusDomain, string, bool) {
	if name == "" || len(name) > 256 || strings.ContainsAny(name, "\x00\r\n") {
		return RadiusDomain{}, "", false
	}
	prefix, user, downlevel := strings.Cut(name, "\\")
	local, realm, upn := strings.Cut(name, "@")
	if downlevel && (prefix == "" || user == "" || strings.Contains(user, "\\") || upn) || upn && (local == "" || realm == "" || strings.Contains(realm, "@")) {
		return RadiusDomain{}, "", false
	}
	for _, r := range routes {
		switch {
		case downlevel && strings.EqualFold(prefix, r.Domain):
			return r, user, true
		case upn && strings.EqualFold(realm, r.Realm):
			return r, name, true
		case !upn && !downlevel && r.Default:
			return r, name, true
		}
	}
	return RadiusDomain{}, "", false
}
