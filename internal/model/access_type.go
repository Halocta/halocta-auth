package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A policy can report VPN without claiming a particular tunnel protocol.
// Include that class and its known subtypes in the aggregate VPN filter.
func VPNAccessTypes() []string {
	return []string{"vpn", "vpn-ssl", "vpn-ikev1", "vpn-ikev2", "vpn-l2tp", "vpn-pptp"}
}

func ValidAccessFilter(v string) bool {
	switch v {
	case "wired", "wireless", "dot1x", "mab", "management", "portal", "test", "unknown":
		return true
	}
	return slices.Contains(VPNAccessTypes(), v)
}

func MatchAccessType(actual, filter string) bool {
	if filter == "vpn" {
		return slices.Contains(VPNAccessTypes(), actual)
	}
	return actual == filter
}

// ValidPolicyAccessType restricts explicit labels to service categories.
// Only device evidence may assert the tunnel protocol.
func ValidPolicyAccessType(v string) bool {
	switch v {
	case "", "vpn", "wired", "wireless", "management", "mab", "portal":
		return true
	}
	return false
}

func (p Policy) ValidateAccessType() error {
	if v := p.Outputs.AccessType; !ValidPolicyAccessType(v) || (v != "" && p.Match.Protocol != "radius") {
		return fmt.Errorf("invalid RADIUS access type in policy %q", p.Name)
	}
	return nil
}

// A rule names the service. Only automatic rules take their label from the NAS.
func ReportedAccessType(detected, assigned string) string {
	if assigned != "" && ValidPolicyAccessType(assigned) {
		return assigned
	}
	return detected
}

// A fallback is scoped to an exact inventory address and an exact NAS value.
// Changes to the address or inventory entry make a saved rule inert.
type RadiusAccessMapping struct {
	Device    string `json:"device"`
	IP        string `json:"ip"`
	Attribute string `json:"attribute"`
	Value     string `json:"value"`
	Type      string `json:"access_type"`
}

type RadiusAccessMappings []RadiusAccessMapping

func (rows RadiusAccessMappings) Validate() error {
	if len(rows) > 128 {
		return fmt.Errorf("接入识别规则最多 128 条")
	}
	seen := map[[4]string]bool{}
	for i, r := range rows {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil {
			p, err := netip.ParsePrefix(r.IP)
			if err != nil || !p.IsSingleIP() {
				return fmt.Errorf("第 %d 条规则需要单个设备地址", i+1)
			}
			ip = p.Addr()
		}
		if ip.Zone() != "" || r.Device == "" || (r.Attribute != "NAS-Identifier" && r.Attribute != "Connect-Info" && r.Attribute != "NAS-Port-Id") ||
			r.Value == "" || len(r.Value) > 253 || !utf8.ValidString(r.Value) || strings.TrimSpace(r.Value) != r.Value || strings.IndexFunc(r.Value, unicode.IsControl) >= 0 ||
			!ValidAccessFilter(r.Type) || r.Type == "unknown" || r.Type == "test" {
			return fmt.Errorf("第 %d 条接入识别规则无效", i+1)
		}
		key := [4]string{r.Device, ip.String(), r.Attribute, r.Value}
		if seen[key] {
			return fmt.Errorf("第 %d 条接入识别规则的匹配条件重复", i+1)
		}
		seen[key] = true
	}
	return nil
}
