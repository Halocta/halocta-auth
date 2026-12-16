package store

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
)

type SoftwareUpdate struct {
	Job    string `json:"job"`
	Digest string `json:"digest"`
	State  string `json:"state"`
}

func (p *PG) SoftwareUpdates(ctx context.Context) (map[string]SoftwareUpdate, error) {
	rows, err := p.pool.Query(ctx, `SELECT node,job,digest,state FROM node_software_updates`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	updates := map[string]SoftwareUpdate{}
	for rows.Next() {
		var node string
		var u SoftwareUpdate
		if err := rows.Scan(&node, &u.Job, &u.Digest, &u.State); err != nil {
			return nil, err
		}
		updates[node] = u
	}
	return updates, rows.Err()
}
func (p *PG) QueueSoftwareUpdate(ctx context.Context, node, job, digest string) error {
	tag, err := p.pool.Exec(ctx, `INSERT INTO node_software_updates(node,job,digest,state)
 SELECT id,$2,$3,'queued' FROM nodes WHERE id=$1 AND token_hash<>'' AND NOT disabled
 AND status->'details'->>'native_auto_update'='true' AND coalesce(status->'details'->>'native_release','')<>$3
 ON CONFLICT(node) DO UPDATE SET job=EXCLUDED.job,digest=EXCLUDED.digest,state='queued',updated_at=now()
 WHERE node_software_updates.state NOT IN ('queued','applying') OR (node_software_updates.state='queued' AND node_software_updates.digest<>EXCLUDED.digest)`, node, job, digest)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (p *PG) PendingSoftware(ctx context.Context, node string) (SoftwareUpdate, error) {
	var u SoftwareUpdate
	err := p.pool.QueryRow(ctx, `SELECT job,digest,state FROM node_software_updates WHERE node=$1 AND state IN ('queued','applying')`, node).Scan(&u.Job, &u.Digest, &u.State)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return u, err
}

func (p *PG) SoftwareResult(ctx context.Context, node, job, digest, state string) error {
	tag, err := p.pool.Exec(ctx, `UPDATE node_software_updates SET state=$4,updated_at=now()
 WHERE node=$1 AND job=$2 AND digest=$3 AND (state='applying' OR state=$4 OR (state='queued' AND $4 IN ('applying','failed')))`, node, job, digest, state)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
