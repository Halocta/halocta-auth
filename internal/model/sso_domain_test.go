package model

import "testing"

func TestSSOIssuerForDomain(t *testing.T) {
	for input, host := range map[string]string{
		" SSO.example.COM ":            "sso.example.com",
		"https://sso.example.com:443/": "sso.example.com",
		"sso.example.com:9443":         "sso.example.com:9443",
		"192.0.2.12:8443":              "192.0.2.12:8443",
		"[2001:db8::1]":                "[2001:db8::1]",
	} {
		got, ok := SSOIssuerForDomain(input)
		if !ok || got != "https://"+host+"/employee/oidc" {
			t.Errorf("%q produced %q", input, got)
		}
	}
	for _, input := range []string{"", "http://sso.example", "sso.example/path", "sso.example?", "sso.example/#fragment", "user@sso.example", "*.example", "x..example", "sso.example:65536", "sso.example:0", "a.example:", "[sso.example]"} {
		if got, ok := SSOIssuerForDomain(input); ok {
			t.Errorf("accepted %q as %q", input, got)
		}
	}
}
