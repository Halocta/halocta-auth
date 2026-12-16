package store

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"halocta/internal/adjoin"
)

func (p *PG) ADMembers(ctx context.Context, node string) ([]adjoin.View, error) {
	rows, err := p.pool.Query(ctx, `SELECT info, seen, CASE WHEN phase IN ('pending','working') AND expires_at<now() THEN 'expired' ELSE phase END,result FROM ad_members WHERE node=$1 ORDER BY member`, node)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	views := []adjoin.View{}
	for rows.Next() {
		var v adjoin.View
		var raw []byte
		if err = rows.Scan(&raw, &v.Seen, &v.Phase, &v.Result); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &v.Member); err != nil {
			return nil, err
		}
		views = append(views, v)
	}
	return views, rows.Err()
}

func (p *PG) QueueADJoin(ctx context.Context, node, member, ticket string, t adjoin.Target) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	res, err := p.pool.Exec(ctx, `UPDATE ad_members a SET ticket=$3,target=$4,phase='pending',result='',expires_at=now()+interval '90 seconds'
 FROM nodes n WHERE a.node=$1 AND a.member=$2 AND n.id=a.node AND NOT n.disabled AND n.token_hash<>'' AND
 a.info @> $4::jsonb AND a.info->>'state'='unjoined' AND a.seen>now()-interval '60 seconds' AND
 (a.phase NOT IN ('pending','working') OR a.expires_at<now())`, node, member, ticket, raw)
	if err == nil && res.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ADMemberPoll records observed state and claims at most one command. A lost
// response expires the command; the operator can read actual membership before retrying.
func (p *PG) ADMemberPoll(ctx context.Context, node, token string, r adjoin.Report) (*adjoin.Order, error) {
	raw, err := json.Marshal(r.Member)
	if err != nil {
		return nil, err
	}
	var order *adjoin.Order
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		res, err := tx.Exec(ctx, `INSERT INTO ad_members(node,member,info) SELECT id,$2,$3 FROM nodes WHERE id=$1 AND token_hash=$4 AND NOT disabled
  ON CONFLICT(node,member) DO UPDATE SET info=EXCLUDED.info,seen=now()`, node, r.ID, raw, token)
		if err != nil {
			return err
		}
		if res.RowsAffected() == 0 {
			return ErrNotFound
		}
		if r.Completed != "" {
			_, err = tx.Exec(ctx, `UPDATE ad_members SET phase='finished',result=$4 WHERE node=$1 AND member=$2 AND ticket=$3 AND phase='working'`, node, r.ID, r.Completed, r.Result)
			if err != nil {
				return err
			}
		}
		var o adjoin.Order
		var target []byte
		err = tx.QueryRow(ctx, `UPDATE ad_members SET phase='working' WHERE node=$1 AND member=$2 AND phase='pending' AND expires_at>now()+interval '45 seconds' AND info @> target AND info->>'state'='unjoined' RETURNING ticket,target,expires_at`, node, r.ID).Scan(&o.Ticket, &target, &o.Until)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if err = json.Unmarshal(target, &o.Target); err != nil {
			return err
		}
		order = &o
		return nil
	})
	return order, err
}
