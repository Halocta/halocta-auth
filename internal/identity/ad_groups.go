package identity

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// DirectoryGroup keeps AD's exact DN for membership matching and a readable
// location so administrators can distinguish groups sharing the same CN.
type DirectoryGroup struct {
	DN   string `json:"dn"`
	Name string `json:"name"`
	Path string `json:"path"`
}

func ADGroupFromDN(value string) (DirectoryGroup, bool) {
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) == 0 || len(dn.RDNs[0].Attributes) != 1 {
		return DirectoryGroup{}, false
	}
	cn := dn.RDNs[0].Attributes[0]
	if !strings.EqualFold(cn.Type, "cn") {
		return DirectoryGroup{}, false
	}
	var containers, domain []string
	for _, rdn := range dn.RDNs[1:] {
		for _, attr := range rdn.Attributes {
			if strings.EqualFold(attr.Type, "dc") {
				domain = append(domain, attr.Value)
			} else {
				containers = append(containers, attr.Value)
			}
		}
	}
	slices.Reverse(containers)
	if len(domain) > 0 {
		containers = append([]string{strings.Join(domain, ".")}, containers...)
	}
	return DirectoryGroup{DN: value, Name: cn.Value, Path: strings.Join(containers, " / ")}, true
}

func (l *LDAP) SearchADGroups(ctx context.Context, pattern string) ([]DirectoryGroup, bool, error) {
	const limit = 25
	conn, err := l.dialAny(ctx)
	if err != nil {
		return nil, false, err
	}
	defer conn.Close()
	if err = l.arm(conn, ctx); err != nil {
		return nil, false, err
	}
	if l.src.BindDN != "" {
		if err = conn.bind(l.src.BindDN, l.src.BindPassword); err != nil {
			return nil, false, fmt.Errorf("identity: ldap service bind: %w", err)
		}
	}
	value := ldap.EscapeFilter(strings.TrimSpace(pattern))
	filter := "(objectClass=group)"
	if value != "" {
		filter = "(&(objectClass=group)(|(cn=*" + value + "*)(sAMAccountName=*" + value + "*)))"
	}
	req := ldap.NewSearchRequest(l.src.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, limit+1, 5, false, filter, []string{"1.1"}, l.searchControls())
	if err = l.arm(conn, ctx); err != nil {
		return nil, false, err
	}
	res, err := conn.Search(req)
	truncated := ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded)
	if res == nil || (err != nil && !truncated) {
		return nil, false, fmt.Errorf("identity: ldap group search: %w", err)
	}
	out := make([]DirectoryGroup, 0, len(res.Entries))
	for _, e := range res.Entries {
		if g, ok := ADGroupFromDN(e.DN); ok {
			out = append(out, g)
		}
	}
	return out[:min(limit, len(out))], truncated || len(out) > limit, nil
}
