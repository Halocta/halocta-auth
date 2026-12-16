package store

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"halocta/internal/model"
)

func (p *PG) AccountingTargets(ctx context.Context, site string) ([]model.AccountingTarget, error) {
	rows, err := p.pool.Query(ctx, `SELECT id::text,name,kind,host(address),port,halocta_read_text('forward:'||id,secret),enabled,groups FROM site_accounting_targets WHERE site=$1 ORDER BY name`, site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AccountingTarget{}
	for rows.Next() {
		var t model.AccountingTarget
		if err := rows.Scan(&t.ID, &t.Name, &t.Kind, &t.Address, &t.Port, &t.Secret, &t.Enabled, &t.Groups); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

var ErrTargetSecret = errors.New("首次配置或修改目标地址时，需要输入共享密钥")

func (p *PG) WriteAccountingTarget(ctx context.Context, site, id string, t *model.AccountingTarget) error {
	return p.withWrite(ctx, "site accounting forwarding: "+site, func(tx pgx.Tx) error {
		if t == nil {
			tag, err := tx.Exec(ctx, `DELETE FROM site_accounting_targets WHERE site=$1 AND id=$2::uuid`, site, id)
			if err == nil && tag.RowsAffected() == 0 {
				return ErrNotFound
			}
			return err
		}
		if t.Groups == nil {
			t.Groups = []string{}
		}
		if id == "" {
			if t.Secret == "" {
				return ErrTargetSecret
			}
			return tx.QueryRow(ctx, `INSERT INTO site_accounting_targets(id,site,name,kind,address,port,secret,enabled,groups)
                SELECT id,$1,$2,$3,$4::inet,$5,halocta_write_text('forward:'||id,$6),$7,$8 FROM (SELECT gen_random_uuid() AS id) n RETURNING id::text`, site, t.Name, t.Kind, t.Address, t.Port, t.Secret, t.Enabled, t.Groups).Scan(&t.ID)
		}
		var old model.AccountingTarget
		err := tx.QueryRow(ctx, `SELECT host(address),port,halocta_read_text('forward:'||id,secret) FROM site_accounting_targets WHERE site=$1 AND id=$2::uuid FOR UPDATE`, site, id).Scan(&old.Address, &old.Port, &old.Secret)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if t.Secret == "" {
			if t.Address != old.Address || t.Port != old.Port {
				return ErrTargetSecret
			}
			t.Secret = old.Secret
		}
		_, err = tx.Exec(ctx, `UPDATE site_accounting_targets SET name=$3,kind=$4,address=$5::inet,port=$6,secret=halocta_write_text('forward:'||id,$7),enabled=$8,groups=$9 WHERE site=$1 AND id=$2::uuid`, site, id, t.Name, t.Kind, t.Address, t.Port, t.Secret, t.Enabled, t.Groups)
		t.ID = id
		return err
	})
}
