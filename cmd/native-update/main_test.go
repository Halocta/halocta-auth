package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestHealthyStatusWithDHCPLeases(t *testing.T) {
	const digest = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	leases := make(map[string]model.DHCPLease)
	for i := 0; i < model.MaxDHCPLeaseBindings; i++ {
		leases[fmt.Sprintf("192.168.%d.%d", i/250, i%250+1)] = model.DHCPLease{
			MAC:     fmt.Sprintf("02:00:00:00:%02x:%02x", i/256, i%256),
			Expires: now.Add(time.Hour),
		}
	}
	raw, err := json.Marshal(map[string]any{
		"config_version": 42,
		"dhcp_leases": model.DHCPLeaseSnapshot{Sampled: now, Scopes: map[string]model.DHCPLeaseScope{
			"guest": {Generation: 1, Leases: leases},
		}},
		"details":        map[string]string{"native_release": digest},
		"services":       []string{"radius"},
		"service_status": map[string]any{"radius": map[string]bool{"reporting": true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) <= 65536 || len(raw) >= 1<<20 {
		t.Fatalf("expected a large but valid heartbeat, got %d bytes", len(raw))
	}
	if !healthyStatus(bytes.NewReader(raw), digest) {
		t.Fatalf("healthy node with %d DHCP leases (%d bytes) would roll back", len(leases), len(raw))
	}
}

func TestHealthyStatusRequiresCompleteNodeReport(t *testing.T) {
	const status = `{"config_version":2,"details":{"native_release":"target"},"services":["radius","tacacs"],"service_status":{"radius":{"reporting":true},"tacacs":{"reporting":true}}}`
	for _, tt := range []struct {
		name, report string
		ok           bool
	}{
		{"both protocols", status, true},
		{"another release", strings.Replace(status, "target", "old", 1), false},
		{"no snapshot", strings.Replace(status, ":2", ":0", 1), false},
		{"partial protocol failure", strings.Replace(status, "true", "false", 1), false},
		{"unknown service selection", strings.Replace(status, `["radius","tacacs"]`, "[]", 1), false},
		{"missing service list", `{"config_version":2,"details":{"native_release":"target","service_revision":4}}`, false},
		{"deliberately disabled", `{"config_version":2,"details":{"native_release":"target","service_revision":4},"services":[]}`, true},
		{"truncated JSON", status[:len(status)-1], false},
		{"two reports", status + status, false},
		{"body at limit", status + strings.Repeat(" ", (1<<20)-len(status)), true},
		{"body over limit", status + strings.Repeat(" ", 1<<20), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := healthyStatus(strings.NewReader(tt.report), "target"); got != tt.ok {
				t.Fatalf("got %t, expected %t", got, tt.ok)
			}
		})
	}
}
