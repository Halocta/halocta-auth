package identity

import (
	"errors"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestSearchProbePartialResults(t *testing.T) {
	one := &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "cn=test,dc=example"}}}
	limit := ldap.NewError(ldap.LDAPResultSizeLimitExceeded, errors.New("size limit exceeded"))
	denied := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("access denied"))
	for _, tt := range []struct {
		name   string
		user   string
		result *ldap.SearchResult
		err    error
		ok     bool
	}{
		{"discovery has an entry", "", one, limit, true},
		{"no entries received", "", &ldap.SearchResult{}, limit, false},
		{"no result", "", nil, limit, false},
		{"specific user ambiguous", "test", one, limit, false},
		{"permission denied", "", one, denied, false},
		{"specific user found", "test", one, nil, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if ok, detail := searchProbeResult("dc=example", tt.user, tt.result, tt.err); ok != tt.ok {
				t.Fatalf("ok = %v, want %v (%s)", ok, tt.ok, detail)
			}
		})
	}
}
