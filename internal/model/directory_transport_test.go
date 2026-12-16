package model

import "testing"

func TestDirectoryTransport(t *testing.T) {
	const plain = "ldap://dc.example.test:389"
	const secure = "ldaps://dc.example.test:636"
	for _, tc := range []struct {
		name, typ, primary, standby string
		allowPlain, startTLS, valid bool
	}{
		{"ldaps", "ldap", secure, "", false, false, true},
		{"starttls and ldaps", "ad", plain, secure, false, true, true},
		{"plain with standby", "ad", plain, "ldap://[::1]:3268", true, false, true},
		{"legacy plain", "ad", plain, "", false, false, true},
		{"secure primary plain failover", "ad", secure, plain, true, false, true},
		{"plain primary secure failover", "ldap", plain, secure, true, false, true},
		{"stale plain bit with StartTLS", "ldap", plain, "", true, true, true},
		{"unknown provider", "other", plain, "", true, false, false},
		{"default LDAP provider", "", plain, "", true, false, true},
		{"userinfo", "ldap", "ldap://user@dc.example.test", "", true, false, false},
		{"path", "ldap", plain + "/dc=example", "", true, false, false},
		{"query", "ldap", plain + "?url=ldap://other", "", true, false, false},
		{"fragment", "ldap", plain + "#other", "", true, false, false},
		{"alternate scheme", "ldap", plain, "cldap://other", true, false, false},
		{"unusable port", "ldap", "ldap://localhost:65536", "", true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := IdentitySource{Type: tc.typ, URL: tc.primary, AllowInsecureBind: tc.allowPlain, StartTLS: tc.startTLS}
			if tc.standby != "" {
				src.Servers = []IdentityServer{{URL: tc.standby}}
			}
			if err := src.ValidateDirectoryTransport(); (err == nil) != tc.valid {
				t.Errorf("valid = %v, error = %v", tc.valid, err)
			}
		})
	}
}
