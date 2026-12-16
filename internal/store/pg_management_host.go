package store

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

type ManagementHost struct {
	Hostname   string     `json:"hostname"`
	AgentNode  string     `json:"agent_node"`
	Protocols  []string   `json:"protocols"`
	Revision   int64      `json:"revision"`
	Applied    int64      `json:"applied"`
	WorkerSeen *time.Time `json:"worker_seen"`
	ApplyError string     `json:"apply_error"`
}

var ErrHostServicesChanged = errors.New("Host service settings changed. Refresh and try again.")
var ErrHostPlacement = errors.New("The local service agent belongs to this site")

func (p *PG) ManagementHost(ctx context.Context) (ManagementHost, error) {
	var h ManagementHost
	err := p.pool.QueryRow(ctx, `SELECT hostname,coalesce(agent_node,''),protocols,revision,applied,worker_seen,apply_error
            FROM management_host WHERE singleton`).Scan(&h.Hostname, &h.AgentNode, &h.Protocols, &h.Revision, &h.Applied, &h.WorkerSeen, &h.ApplyError)
	return h, err
}

func (p *PG) SetHostService(ctx context.Context, service string, on bool, expected int64) error {
	if service == "sso" {
		if on {
			return p.AssignSSORole(ctx, "management", "", nil, true)
		}
		_, err := p.pool.Exec(ctx, `UPDATE sso_node_roles SET enabled=false WHERE enabled AND
            (target='management' OR on_management_host OR site_node=(SELECT agent_node FROM management_host WHERE singleton))`)
		return err
	}
	if service != "tacacs" && service != "radius" {
		return errors.New("unsupported service")
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var enabled bool
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT $1=ANY(protocols), revision FROM management_host WHERE singleton FOR UPDATE`, service).Scan(&enabled, &revision); err != nil {
			return err
		}
		if enabled == on {
			return nil
		}
		if revision != expected {
			return ErrHostServicesChanged
		}
		_, err := tx.Exec(ctx, `UPDATE management_host SET protocols=CASE WHEN $2 THEN array_append(protocols,$1) ELSE array_remove(protocols,$1) END,
            revision=revision+1, apply_error='' WHERE singleton`, service, on)
		return err
	})
}

var ErrNodeServiceControl = errors.New("Service changes require an enrolled, active site node with remote protocol control")
var errServiceUnchanged = errors.New("service already set")

func (p *PG) SetNodeService(ctx context.Context, id, protocol string, enabled bool, expected int64) error {
	if protocol != "tacacs" && protocol != "radius" {
		return ErrNodeServiceControl
	}
	err := p.withWrite(ctx, "node service: "+id+" "+protocol, func(tx pgx.Tx) error {
		var services []string
		var revision int64
		var ready bool
		err := tx.QueryRow(ctx, `SELECT services,service_revision,
			token_hash<>'' AND NOT disabled AND coalesce(status#>>'{details,service_control}','')='true'
			AND NOT EXISTS(SELECT FROM management_host WHERE agent_node=n.id)
			FROM nodes n WHERE id=$1 FOR UPDATE`, id).Scan(&services, &revision, &ready)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !ready {
			return ErrNodeServiceControl
		}
		if slices.Contains(services, protocol) == enabled {
			return errServiceUnchanged
		}
		if revision != expected {
			return ErrHostServicesChanged
		}
		_, err = tx.Exec(ctx, `UPDATE nodes SET services=CASE WHEN $3 THEN array_append(services,$2) ELSE array_remove(services,$2) END,
			service_revision=service_revision+1 WHERE id=$1`, id, protocol, enabled)
		return err
	})
	if errors.Is(err, errServiceUnchanged) {
		return nil
	}
	return err
}
