package model

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// RadiusNetworkGrant contains optional session attributes and an inline ACL.
// FilterID on the profile is the separate way to select a named filter on a NAS.
type RadiusNetworkGrant struct {
	AccountingGroup string     `json:"accounting_group,omitempty"`
	ACL             *RadiusACL `json:"acl,omitempty"`
	IdleTimeout     uint32     `json:"idle_timeout,omitempty"`
	InterimInterval uint32     `json:"acct_interim_interval,omitempty"`
	ServiceType     string     `json:"service_type,omitempty"`
	FramedIP        string     `json:"framed_ip_address,omitempty"`
	FramedPool      string     `json:"framed_pool,omitempty"`
}

const (
	ACLNASFilterRule = "nas-filter-rule"
	ACLCiscoIngress  = "cisco-ingress"
	ACLCiscoEgress   = "cisco-egress"

	// Leave room in the 4096-byte packet for EAP, MPPE, username and framing.
	MaxRadiusACLReplyBytes = 3072
)

type RadiusACL struct {
	Format string   `json:"format"`
	Rules  []string `json:"rules"`
}

func (a RadiusACL) CiscoPrefix() string {
	switch a.Format {
	case ACLCiscoIngress:
		return "ip:inacl#"
	case ACLCiscoEgress:
		return "ip:outacl#"
	default:
		return ""
	}
}

func (a RadiusACL) validate() error {
	if a.Format != ACLNASFilterRule && a.CiscoPrefix() == "" {
		return fmt.Errorf("unknown RADIUS ACL format %q", a.Format)
	}
	if len(a.Rules) == 0 {
		return fmt.Errorf("RADIUS ACL requires at least one rule")
	}
	wireBytes := 0
	for i, rule := range a.Rules {
		rule = strings.TrimSpace(rule)
		fields := strings.Fields(rule)
		if len(fields) < 2 || (fields[0] != "permit" && fields[0] != "deny") ||
			strings.IndexFunc(rule, func(r rune) bool { return r != '\t' && (r < ' ' || r > '~') }) >= 0 {
			return fmt.Errorf("invalid ACL rule %d: use one printable permit or deny rule per line", i+1)
		}
		if a.Format == ACLNASFilterRule {
			if len(fields) < 7 || (fields[1] != "in" && fields[1] != "out") || fields[3] != "from" ||
				!slices.Contains(fields[5:len(fields)-1], "to") {
				return fmt.Errorf("invalid IPFilterRule on line %d: expected action, direction, protocol, source and destination", i+1)
			}
			if _, err := strconv.ParseUint(fields[2], 10, 8); err != nil && fields[2] != "ip" {
				return fmt.Errorf("invalid IPFilterRule protocol on line %d: use an IP protocol number or ip", i+1)
			}
			if len(rule) > 253 {
				return fmt.Errorf("IPFilterRule on line %d exceeds FreeRADIUS's 253-byte rule limit", i+1)
			}
			wireBytes += len(rule) + 1
		} else {
			valueBytes := len(a.CiscoPrefix()) + len(strconv.Itoa(i+1)) + 1 + len(rule)
			if valueBytes > 247 {
				return fmt.Errorf("Cisco ACL rule %d exceeds a Cisco-AVPair's 247-byte payload", i+1)
			}
			wireBytes += valueBytes + 8
		}
	}
	if a.Format == ACLNASFilterRule {
		wireBytes--
		// FreeRADIUS 3.2.7 encodes an empty final attribute at this boundary.
		if wireBytes%253 == 0 {
			return fmt.Errorf("edit the IPFilterRule lengths so the combined payload is not an exact multiple of 253 bytes")
		}
		wireBytes += 2 * ((wireBytes + 252) / 253)
	}
	if wireBytes > MaxRadiusACLReplyBytes {
		return fmt.Errorf("RADIUS ACL exceeds the reply budget")
	}
	return nil
}

func (r RadiusAttrs) Validate() error {
	if err := r.VendorAttributes.Validate(); err != nil {
		return err
	}
	if group := r.AccountingGroup; group != "" {
		if len(group) > 253 || strings.TrimSpace(group) != group || strings.IndexFunc(group, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return fmt.Errorf("invalid RADIUS Class group")
		}
		for _, template := range r.VendorAttributes {
			for name := range template {
				if strings.EqualFold(name, "Class") {
					return fmt.Errorf("Class is already configured in the accounting group")
				}
			}
		}
	}
	if r.FramedIP != "" {
		ip, err := netip.ParseAddr(r.FramedIP)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("Framed-IP-Address requires an IPv4 address")
		}
		if r.FramedPool != "" {
			return fmt.Errorf("choose either a framed IPv4 address or a pool")
		}
	}
	if len(r.FramedPool) > 253 || strings.IndexFunc(r.FramedPool, func(r rune) bool { return r < ' ' }) >= 0 {
		return fmt.Errorf("invalid Framed-Pool name")
	}
	if r.ServiceType != "" {
		if number, err := strconv.ParseUint(r.ServiceType, 10, 32); err != nil || number == 0 {
			switch r.ServiceType {
			case "Login-User", "Framed-User", "Callback-Login-User", "Callback-Framed-User", "Outbound-User",
				"Administrative-User", "NAS-Prompt-User", "Authenticate-Only", "Callback-NAS-Prompt",
				"Call-Check", "Callback-Administrative", "Voice", "Fax", "Modem-Relay", "IAPP-Register",
				"IAPP-AP-Check", "Authorize-Only":
			default:
				return fmt.Errorf("invalid RADIUS Service-Type")
			}
		}
	}
	if r.ACL == nil {
		return nil
	}
	if err := r.ACL.validate(); err != nil {
		return err
	}
	if r.FilterID != "" {
		return fmt.Errorf("choose either Filter-Id or inline ACL rules")
	}
	for _, template := range r.VendorAttributes {
		for name, values := range template {
			switch strings.ToLower(name) {
			case "filter-id", "nas-filter-rule", "nas-traffic-rule":
				if len(values) != 0 {
					return fmt.Errorf("vendor attribute %q conflicts with the inline ACL", name)
				}
			case "cisco-avpair":
				for _, value := range values {
					lower := strings.ToLower(strings.TrimSpace(value))
					if strings.HasPrefix(lower, "ip:inacl") || strings.HasPrefix(lower, "ip:outacl") ||
						strings.HasPrefix(lower, "acs:ciscosecure-defined-acl") {
						return fmt.Errorf("vendor attribute %q contains a second ACL", name)
					}
				}
			}
		}
	}
	return nil
}

func (p RadiusProfile) Attrs() RadiusAttrs {
	return RadiusAttrs{
		VLAN: p.VLAN, SessionTimeout: p.SessionTimeout, FilterID: p.FilterID,
		VendorAttributes: p.VendorAttributes, RadiusNetworkGrant: p.RadiusNetworkGrant,
	}
}
