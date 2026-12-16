package model

import (
	"errors"
	"net/netip"
)

const (
	MaxNodeNetworkInterfaces = 256
	MaxNodeInterfaceIPv4     = 16
)

// NodeNetworkInterface describes a link in the namespace used by the site agent.
// IPv4 contains host addresses with prefix lengths. VLAN is present only for a
// VLAN subinterface whose tag the kernel reports.
type NodeNetworkInterface struct {
	Name string   `json:"name"`
	Up   bool     `json:"up"`
	IPv4 []string `json:"ipv4,omitempty"`
	VLAN *int     `json:"vlan,omitempty"`
}

func ValidNodeInterfaceName(name string) bool {
	return dhcpInterface.MatchString(name) && name != "lo"
}

func ValidateNodeInterfaces(links []NodeNetworkInterface) error {
	if len(links) > MaxNodeNetworkInterfaces {
		return errors.New("too many network interfaces")
	}
	seen := make(map[string]bool, len(links))
	for _, link := range links {
		if !ValidNodeInterfaceName(link.Name) || seen[link.Name] {
			return errors.New("invalid or duplicate network interface name")
		}
		seen[link.Name] = true
		if link.VLAN != nil && (*link.VLAN < 0 || *link.VLAN > 4094) {
			return errors.New("invalid interface VLAN ID")
		}
		if len(link.IPv4) > MaxNodeInterfaceIPv4 {
			return errors.New("too many interface IPv4 addresses")
		}
		for _, cidr := range link.IPv4 {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil || !prefix.Addr().Is4() {
				return errors.New("invalid interface IPv4 prefix")
			}
		}
	}
	return nil
}
