package identity

import (
	"halocta/internal/model"
	"slices"
	"testing"
)

func TestADOrganizationalUnitSubtree(t *testing.T) {
	src := model.IdentitySource{Type: "ad", GroupMap: map[string][]string{"OU=WiFi,DC=EXAMPLE,DC=org": {"wireless"}, "cn=Other,dc=example,dc=org": {"other"}}}
	for _, tt := range []struct {
		dn      string
		allowed bool
	}{
		{"cn=device,ou=wifi,dc=example,dc=org", true},
		{`cn=Last\, First,ou=lab,ou=wifi,dc=example,dc=org`, true},
		{"cn=device,ou=otherwifi,dc=example,dc=org", false},
		{"cn=device,ou=wifi,dc=wrong,dc=org", false},
		{"bad DN", false},
	} {
		var groups []string
		NewLDAP(src).addOUGroups(tt.dn, func(g string) { groups = append(groups, g) })
		if slices.Contains(groups, "wireless") != tt.allowed {
			t.Errorf("%s mapped to %v", tt.dn, groups)
		}
	}
}
