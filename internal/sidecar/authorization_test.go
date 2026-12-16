package sidecar

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestAuthorizationSnapshotKeepsFortinetGroups(t *testing.T) {
	groups := []string{"VPN-OPS", "VPN-OFFICE"}
	for _, name := range []string{"Fortinet-Group-Name", "fortinet-group-name"} {
		attrs := auditAttributes(authResponse{
			name:                 restReplyValues{Values: groups},
			"Fortinet-Other-VSA": restReplyValues{Values: []string{"private"}},
		})
		if !slices.Equal(attrs[name], groups) {
			t.Fatalf("%s: got %v, want %v", name, attrs[name], groups)
		}
		if !slices.Equal(attrs["Fortinet-Other-VSA"], []string{"[redacted]"}) {
			t.Fatal("unexpected value for unknown Fortinet attribute")
		}
	}
}

func TestAuthorizationSnapshotOmitsSensitiveValues(t *testing.T) {
	reply := authResponse{"Tunnel-Private-Group-ID": "310", "Custom-Secret": "do-not-store", "State": "private-state", "Cisco-AVPair": restReplyValues{Values: []string{"url-redirect=https://portal/private-token", "url-redirect-acl=RESTRICT", "ip:inacl#1=permit tcp any any"}}}
	data, _ := json.Marshal(auditAttributes(reply))
	for _, secret := range []string{"do-not-store", "private-token", "private-state"} {
		if strings.Contains(string(data), secret) {
			t.Fatal("sensitive value in grant")
		}
	}
	for _, want := range []string{"310", "url-redirect-acl=RESTRICT", "ip:inacl#1=permit tcp any any"} {
		if !strings.Contains(string(data), want) {
			t.Fatal("missing network attribute", want)
		}
	}
}
