package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"halocta/internal/adjoin"
	"halocta/internal/identity"
	"halocta/internal/model"
)

func memberRPC(ctx context.Context, path string, body *adjoin.LocalRequest, result any) error {
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	method, endpoint := http.MethodGet, "http://member/status"
	var reader io.Reader
	if body != nil {
		method, endpoint = http.MethodPost, "http://member/join"
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		defer clear(raw)
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return err
	}
	client := http.Client{Transport: transport, Timeout: 45 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("AD member unavailable")
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(result)
}

func (a *agent) adConfig() (model.Config, error) {
	raw, err := os.ReadFile(filepath.Join(a.stateDir, snapshotFile))
	if err != nil {
		return model.Config{}, err
	}
	var env snapshotEnvelope
	err = json.Unmarshal(raw, &env)
	return env.Config, err
}

func adSourceFor(cfg model.Config, m adjoin.Member) (model.IdentitySource, bool) {
	source := ""
	if m.ID == adjoin.LegacyID && strings.EqualFold(os.Getenv("HALOCTA_WINBIND_DOMAIN"), m.Domain) {
		source = os.Getenv("HALOCTA_WINBIND_SOURCE")
	}
	if m.ID != adjoin.LegacyID && cfg.Site != nil {
		for _, route := range cfg.Site.RadiusDomains {
			if route.Join == m.ID && strings.EqualFold(route.Domain, m.Domain) {
				source = route.Source
				break
			}
		}
	}
	for _, src := range cfg.IdentitySources {
		if src.Name == source && src.Type == "ad" && src.BindDN != "" && src.BindPassword != "" && strings.EqualFold(identity.ADRealm(src.BaseDN), m.Realm) {
			return src, true
		}
	}
	return model.IdentitySource{}, false
}

func (a *agent) joinAD(ctx context.Context, socket string, m adjoin.Member, o adjoin.Order) string {
	if !time.Now().Before(o.Until) || o.Target != m.Target {
		return "configuration_changed"
	}
	cfg, err := a.adConfig()
	if err != nil {
		return "configuration_changed"
	}
	src, ok := adSourceFor(cfg, m)
	if !ok || src.Name != o.Source || src.BindDN != m.Account {
		return "configuration_changed"
	}
	ctx, cancel := context.WithDeadline(ctx, o.Until)
	defer cancel()
	lookupCtx, endLookup := context.WithTimeout(ctx, 4*time.Second)
	name, err := identity.NewSnapshotLDAP(src, true).JoinUsername(lookupCtx)
	endLookup()
	if err != nil {
		return "account_unavailable"
	}
	q := adjoin.LocalRequest{Realm: o.Realm, Machine: o.Machine, Username: name, Password: src.BindPassword}
	var result string
	if memberRPC(ctx, socket, &q, &result) != nil {
		return "join_failed"
	}
	return result
}

func (a *agent) runADMembers(ctx context.Context) {
	completions := map[string]adjoin.Report{}
	for ctx.Err() == nil {
		paths := map[string]string{}
		if _, err := os.Stat(adjoin.LegacySocket); err == nil {
			paths[adjoin.LegacyID] = adjoin.LegacySocket
		}
		sockets, _ := filepath.Glob("/run/halocta/joins/*/manage.sock")
		for _, path := range sockets {
			paths[filepath.Base(filepath.Dir(path))] = path
		}
		if len(paths) > 0 {
			cfg, err := a.adConfig()
			if err == nil {
				for id, path := range paths {
					var m adjoin.Member
					probe, cancel := context.WithTimeout(ctx, 4*time.Second)
					err := memberRPC(probe, path, nil, &m)
					cancel()
					if err != nil {
						continue
					}
					m.ID = id
					if src, ok := adSourceFor(cfg, m); ok {
						m.Source = src.Name
						m.Account = src.BindDN
					}
					report := completions[id]
					report.Member = m
					raw, _ := json.Marshal(report)
					reply, err := a.post(ctx, a.client, "/v1/node/ad-members", "", raw)
					if err != nil {
						continue
					}
					delete(completions, id)
					var order adjoin.Order
					if len(reply) > 0 && json.Unmarshal(reply, &order) == nil && order.Ticket != "" {
						completions[id] = adjoin.Report{Completed: order.Ticket, Result: a.joinAD(ctx, path, m, order)}
					}
				}
			}
		}
		if !sleepContext(ctx, 5*time.Second) {
			return
		}
	}
}
