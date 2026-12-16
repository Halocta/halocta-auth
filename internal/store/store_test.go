package store

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestJSONFileLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	raw := `{
	  "users": [{"username": "alice", "hash": "$argon2id$v=19$m=64,t=1,p=1$AAAA$AAAA", "groups": ["admins"]}],
	  "devices": [{"name": "core", "ip": "10.0.0.1", "groups": ["core"]}],
	  "policies": [{"name": "p1", "priority": 1, "enabled": true, "allow": true,
	                 "match": {"user_groups": ["admins"], "protocol": "tacacs"},
	                 "outputs": {"priv_lvl": 15}}]
	}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, v1, err := JSONFile{Path: path}.LoadConfig(context.Background())
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.Users) != 1 || cfg.Users[0].Username != "alice" || len(cfg.Users[0].Groups) != 1 {
		t.Fatalf("users = %+v", cfg.Users)
	}
	if len(cfg.Devices) != 1 || cfg.Devices[0].Name != "core" {
		t.Fatalf("devices = %+v", cfg.Devices)
	}
	if len(cfg.Policies) != 1 || cfg.Policies[0].Outputs.PrivLvl == nil || *cfg.Policies[0].Outputs.PrivLvl != 15 {
		t.Fatalf("policies = %+v", cfg.Policies)
	}

	// Unchanged file: same version. Bumped mtime: new version.
	if _, v2, _ := (JSONFile{Path: path}).LoadConfig(context.Background()); v2 != v1 {
		t.Fatalf("version changed without file change: %d -> %d", v1, v2)
	}
	future := time.Now().Add(time.Minute)
	if err := os.Chtimes(path, future, future); err != nil {
		t.Fatal(err)
	}
	if _, v3, _ := (JSONFile{Path: path}).LoadConfig(context.Background()); v3 <= v1 {
		t.Fatalf("version %d should exceed %d after touch", v3, v1)
	}
}

func TestJSONFileErrors(t *testing.T) {
	if _, _, err := (JSONFile{Path: filepath.Join(t.TempDir(), "missing.json")}).LoadConfig(context.Background()); err == nil {
		t.Fatal("missing file accepted")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	os.WriteFile(bad, []byte("{not json"), 0o600)
	if _, _, err := (JSONFile{Path: bad}).LoadConfig(context.Background()); err == nil {
		t.Fatal("malformed json accepted")
	}
}

func TestDiscardAcct(t *testing.T) {
	if err := (DiscardAcct{}).WriteAcct(context.Background(), []model.AcctEvent{{Kind: "start"}}); err != nil {
		t.Fatalf("discard sink errored: %v", err)
	}
}
