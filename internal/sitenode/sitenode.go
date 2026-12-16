// Package sitenode is what makes a protocol service part of a site node
// (docs/design-distributed.md): the service reads its configuration from the
// snapshot the node agent keeps on this machine, and records its events on
// the local queue for the agent to forward. TACACS+ and RADIUS use it alike;
// with it a service needs neither the database nor the management node to
// authenticate.
package sitenode

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

// SnapshotEnvelope is what the management node sends and the node agent's
// local endpoint serves: the configuration with the version it was issued
// at, the node's own name, and the settings of its site.
type SnapshotEnvelope struct {
	EndpointPolicies []model.Policy        `json:"endpoint_policies,omitempty"`
	PortalFlows      model.NodePortalFlows `json:"portal_flows,omitempty"`
	Version          int64                 `json:"version"`
	Site             string                `json:"site"`
	Node             string                `json:"node,omitempty"`
	Settings         *model.SiteSettings   `json:"settings,omitempty"`
	Changed          bool                  `json:"changed,omitempty"`
	Config           model.Config          `json:"config"`
}

// Source is a configuration source over the node agent's local endpoint.
// The agent answers from the file it keeps on disk, so the source works
// whether or not the agent can reach the management node.
type Source struct {
	url    string
	client *http.Client

	mu       sync.Mutex
	node     string              // the node's name as the management node assigned it
	settings *model.SiteSettings // the site's settings, as last loaded
}

// NewSource returns a Source reading the snapshot the node agent serves at
// url.
func NewSource(url string) *Source {
	return &Source{url: url, client: &http.Client{Timeout: 10 * time.Second}}
}

// LoadConfig implements store.ConfigSource.
func (s *Source) LoadConfig(ctx context.Context) (model.Config, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return model.Config{}, 0, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return model.Config{}, 0, fmt.Errorf("local snapshot: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return model.Config{}, 0, fmt.Errorf("local snapshot: %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return model.Config{}, 0, fmt.Errorf("local snapshot: %w", err)
	}
	var env SnapshotEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return model.Config{}, 0, fmt.Errorf("local snapshot: %w", err)
	}
	// Keep the compatibility settings view free of authentication material.
	// The node snapshot supplies application secrets and visitor verifiers
	// in config.site, including when the site policy is also present.
	cfg := env.Config
	env.PortalFlows.Restore(cfg.Portal)
	if len(env.EndpointPolicies) > 0 {
		cfg.Policies = env.EndpointPolicies
	}
	if env.Settings != nil {
		env.Settings.PortalPasses = nil
		env.Settings.PortalApps = nil
		site := *env.Settings
		if cfg.Site != nil {
			site.PortalPasses = cfg.Site.PortalPasses
			site.PortalApps = cfg.Site.PortalApps
		}
		cfg.Site = &site
	}
	s.mu.Lock()
	s.node, s.settings = env.Node, env.Settings
	s.mu.Unlock()
	return cfg, env.Version, nil
}

// NodeID is the name the management node assigned this node when it was
// enrolled; every snapshot carries it.
func (s *Source) NodeID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.node
}

// Settings are the site's settings as last loaded; nil until the first
// snapshot.
func (s *Source) Settings() *model.SiteSettings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// storeConfigSource is a check that the Source is a ConfigSource.
var _ store.ConfigSource = (*Source)(nil)

// Wait polls src until a configuration can be loaded from it, and returns
// the first error once it has given up. A site node starts from the snapshot
// on disk; on a first deployment there is none until the node agent has
// fetched it, so the service waits for that rather than exiting. It gives
// up after five minutes.
func Wait(ctx context.Context, src store.ConfigSource, logger *slog.Logger) error {
	const every = 2 * time.Second
	for attempt := 0; ; attempt++ {
		_, _, err := src.LoadConfig(ctx)
		switch {
		case err == nil:
			return nil
		case ctx.Err() != nil:
			return ctx.Err()
		case attempt >= 150:
			return fmt.Errorf("no configuration snapshot arrived in 5m: %w", err)
		case attempt%15 == 0:
			logger.Warn("waiting for the first configuration snapshot", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(every):
		}
	}
}
