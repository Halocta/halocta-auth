package model

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// A directory endpoint is a server address. Search bases, filters, referrals,
// and credentials are not part of the address accepted by the dialer.
func ParseDirectoryEndpoint(endpoint string) (*url.URL, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || (u.Scheme != "ldap" && u.Scheme != "ldaps") ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || strings.Contains(endpoint, "#") ||
		strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("directory endpoint must be ldap://host[:port] or ldaps://host[:port]")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, errors.New("invalid directory endpoint port")
		}
	}
	return u, nil
}

// ValidateDirectoryTransport validates every configured address. Its scheme
// and the source's StartTLS setting determine the protocol for that address.
func (src IdentitySource) ValidateDirectoryTransport() error {
	if src.Type != "" && src.Type != "ldap" && src.Type != "ad" {
		return errors.New("directory transport requires an LDAP or AD identity source")
	}
	if _, err := ParseDirectoryEndpoint(src.URL); err != nil {
		return err
	}
	for i, server := range src.Servers {
		if _, err := ParseDirectoryEndpoint(server.URL); err != nil {
			return fmt.Errorf("server %d: %w", i+1, err)
		}
	}
	return nil
}

func (src IdentitySource) UsesDirectoryTLS(endpoint string) bool {
	return src.StartTLS || strings.HasPrefix(strings.ToLower(endpoint), "ldaps://")
}

func (src IdentitySource) HasDirectoryTLS() bool {
	if src.UsesDirectoryTLS(src.URL) {
		return true
	}
	for _, s := range src.Servers {
		if src.UsesDirectoryTLS(s.URL) {
			return true
		}
	}
	return false
}

// WithLegacyTransport emits the compatibility bit understood by older nodes.
// They support this setting only when all endpoints are ordinary LDAP.
func (src IdentitySource) WithLegacyTransport() IdentitySource {
	src.AllowInsecureBind = !src.HasDirectoryTLS() && src.ValidateDirectoryTransport() == nil
	return src
}
