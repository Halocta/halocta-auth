package model

import (
	"net/netip"
	"net/url"
	"strings"
)

// NormalizeSystemOrigin accepts the host[:port] and HTTPS forms used by the
// installer and the console. Compare origins after removing default ports and
// normalizing DNS case and IP literals, before deriving any service URLs.
func NormalizeSystemOrigin(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "%") {
		return "", false
	}
	issuer, ok := SSOIssuerForDomain(raw)
	if !ok {
		return "", false
	}
	origin := strings.TrimSuffix(issuer, "/employee/oidc")
	u, err := url.Parse(origin)
	if err != nil {
		return "", false
	}
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err != nil {
		// Browsers interpret numeric final labels as alternate IPv4 forms.
		last := host[strings.LastIndexByte(host, '.')+1:]
		if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(last, "0x") {
			return "", false
		}
	}
	return origin, true
}
