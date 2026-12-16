package model

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var portalGatewayID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
var portalTicket = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)

func ValidPortalGatewayID(id string) bool { return portalGatewayID.MatchString(id) }

const PortalIngressSiteHeader = "X-Halocta-Portal-Site"

// PortalTicketSite extracts the routing hint. The site still verifies the
// entire ticket against its own session or OAuth state.
func PortalTicketSite(ticket string) (string, bool) {
	site, nonce, ok := strings.Cut(ticket, ".")
	return site, ok && ValidPortalGatewayID(site) && portalTicket.MatchString(nonce)
}

func PortalCookieName(site string) string {
	if site != "" {
		return "__Host-halocta-portal-" + site
	}
	return "__Host-halocta-portal"
}

// Keep reviewer authentication separate from a browser doing OAuth.
func PortalReviewerCookieName(site string) string { return "__Host-halocta-review-" + site }

// PortalRuntime is the site's Portal address and recently reported gateway entries.
// It is sent in node health reports and carries no credentials.
type PortalRuntime struct {
	SponsorEnabled   bool                `json:"sponsor_enabled,omitempty"`
	GatewaySupported bool                `json:"gateway_supported,omitempty"`
	Origin           string              `json:"origin,omitempty"`
	IngressSite      string              `json:"ingress_site,omitempty"`
	GatewayEnabled   bool                `json:"gateway_enabled,omitempty"`
	CWAEnabled       bool                `json:"cwa_enabled,omitempty"`
	Gateways         []PortalGatewayLink `json:"gateways,omitempty"`
}

type PortalGatewayLink struct {
	ID  string `json:"id"`
	URL string `json:"url"`
}

func ValidPortalOrigin(address string) bool {
	u, err := url.Parse(address)
	return err == nil && len(address) <= 160 && !strings.ContainsAny(address, "\\?#") &&
		u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Path == ""
}

// PortalGatewayAddress accepts the HTTP redirect address of the reference
// gateway. Its host is checked against the guest network by the site.
func PortalGatewayAddress(address string) (netip.Addr, bool) {
	u, err := url.Parse(address)
	if err != nil || len(address) > 80 || strings.ContainsAny(address, "\\?#") ||
		u.Scheme != "http" || u.User != nil || u.Path != "/" || u.RawPath != "" {
		return netip.Addr{}, false
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return netip.Addr{}, false
	}
	return DHCPIPv4(u.Hostname())
}

func (p PortalRuntime) Valid() bool {
	if p.SponsorEnabled && !p.CWAEnabled && !p.GatewayEnabled {
		return false
	}
	if p.Origin == "" {
		return p.IngressSite == "" && !p.GatewayEnabled && !p.CWAEnabled && len(p.Gateways) == 0
	}
	if !ValidPortalOrigin(p.Origin) || (p.IngressSite != "" && !ValidPortalGatewayID(p.IngressSite)) ||
		(!p.GatewayEnabled && len(p.Gateways) != 0) {
		return false
	}
	for _, link := range p.Gateways {
		if _, ok := PortalGatewayAddress(link.URL); !ok || !ValidPortalGatewayID(link.ID) {
			return false
		}
	}
	return true
}
