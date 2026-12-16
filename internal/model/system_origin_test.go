package model

import "testing"

func TestNormalizeSystemOrigin(t *testing.T) {
	for raw, want := range map[string]string{
		"HTTPS://Console.Example:443/": "https://console.example",
		"sso.example:9443":             "https://sso.example:9443",
		"[2001:0db8::1]:8443":          "https://[2001:db8::1]:8443",
		"192.0.2.1":                    "https://192.0.2.1",
		"localhost":                    "https://localhost",
	} {
		if v, ok := NormalizeSystemOrigin(raw); !ok || v != want {
			t.Errorf("%q normalized to %q, want %q", raw, v, want)
		}
	}
	for _, raw := range []string{"", "http://example.org", "a..test", "https://guest.test:0", "guest.test:65536",
		"https://login:pass@admin.test", "admin.test/portal", "a.test?", "a.test#fragment", "a.test:443//", "a.test:443\\portal",
		"0x7f000001", "127.1", "0177.0.0.1", "admin.test%0A", "[fe80::1%25eth0]", "*.test"} {
		if _, ok := NormalizeSystemOrigin(raw); ok {
			t.Errorf("accepted invalid address %q", raw)
		}
	}
}
