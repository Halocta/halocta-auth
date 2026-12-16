//go:build linux

package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestDHCPApplyRollbackAndDisable(t *testing.T) {
	base := t.TempDir()
	// Fail after the syntax check to exercise the already-stopped service rollback.
	fake := `#!/bin/sh
if [ "$1" = "-check" ]; then exit 0; fi
if grep -q bad-configuration "$2"; then exit 3; fi
echo ready > "$6"
exec sleep 60
`
	if err := os.WriteFile(filepath.Join(base, "dhcp-sensor"), []byte(fake), 0755); err != nil {
		t.Fatal(err)
	}
	r := dhcpRuntime{root: filepath.Join(base, "dhcp"), agent: &agent{state: nodeState{NodeID: "n"}, binDir: base, spoolDir: base, log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	defer func() {
		if r.group != nil {
			r.group.stop()
		}
	}()
	cfg := model.DHCPConfig{Revision: 1, Networks: []model.DHCPNetwork{{ID: "office", Generation: 1, PrimaryNode: "n", Mode: "mirror", Interface: "lo", CIDR: "192.0.2.0/24"}}}
	if err := r.apply(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	invalid := model.DHCPConfig{Revision: 2, Networks: append([]model.DHCPNetwork(nil), cfg.Networks...)}
	invalid.Networks[0].ID = "bad-configuration"
	if err := r.apply(context.Background(), invalid); err == nil {
		t.Fatal("accepted failed candidate")
	}
	if r.active.Revision != 1 || !r.group.alive() {
		t.Fatal("previous sensor did not recover")
	}
	disk, err := os.ReadFile(filepath.Join(r.root, "active.json"))
	if err != nil {
		t.Fatal(err)
	}
	var actual model.DHCPConfig
	if err = json.Unmarshal(disk, &actual); err != nil || actual.Revision != 1 {
		t.Fatalf("cached rollback: %v %d", err, actual.Revision)
	}
	empty := model.DHCPConfig{Revision: 3, Networks: []model.DHCPNetwork{}}
	if err := r.apply(context.Background(), empty); err != nil {
		t.Fatal(err)
	}
	if len(r.group.children) != 0 || r.agent.dhcpReport.State != "disabled" {
		t.Fatal("disabled service still running")
	}
	t.Setenv("HALOCTA_ENROLL_TOKEN", "test-secret")
	if strings.Contains(strings.Join(r.environment(), "\n"), "test-secret") {
		t.Fatal("child received node credential")
	}
}
