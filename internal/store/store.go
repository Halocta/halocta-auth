// Package store abstracts where configuration comes from and where
// accounting goes. M1 ships a JSON-file source for single-binary setups and
// a PostgreSQL source for the real deployment (store/pg.go).
package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"halocta/internal/model"
)

// ConfigSource loads the full configuration and its version. Versions only
// need to increase monotonically per source.
type ConfigSource interface {
	LoadConfig(ctx context.Context) (model.Config, int64, error)
}

// AcctSink persists batches of accounting events.
type AcctSink interface {
	WriteAcct(ctx context.Context, events []model.AcctEvent) error
}

// JSONFile is a ConfigSource backed by one JSON file. The file's mtime is
// the version, so unchanged files are not reloaded.
type JSONFile struct {
	Path string
}

// Load implements ConfigSource.
func (j JSONFile) LoadConfig(_ context.Context) (model.Config, int64, error) {
	var cfg model.Config
	raw, err := os.ReadFile(j.Path)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: read %s: %w", j.Path, err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, 0, fmt.Errorf("store: parse %s: %w", j.Path, err)
	}
	info, err := os.Stat(j.Path)
	if err != nil {
		return cfg, 0, err
	}
	return cfg, info.ModTime().UnixNano(), nil
}

// DiscardAcct is an AcctSink that drops events (used when no database is
// configured; counters in the writer still observe the traffic).
type DiscardAcct struct{}

// WriteAcct implements AcctSink.
func (DiscardAcct) WriteAcct(context.Context, []model.AcctEvent) error { return nil }
