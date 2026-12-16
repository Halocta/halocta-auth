package store

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"halocta/internal/model"
)

var ErrADFSConflict = errors.New("配置已变更，请刷新后重试")

func ReadADFS(ctx context.Context, pool *pgxpool.Pool, secret bool) (model.ADFSConnection, error) {
	var cfg model.ADFSConnection
	err := pool.QueryRow(ctx, `SELECT config, revision,client_secret<>'', CASE WHEN $1 THEN public.halocta_federation_secret() ELSE '' END FROM public.sso_adfs WHERE singleton`, secret).Scan(&cfg, &cfg.Revision, &cfg.HasSecret, &cfg.Secret)
	if errors.Is(err, pgx.ErrNoRows) {
		return model.ADFSConnection{}, nil
	}
	return cfg, err
}
func (p *PG) ADFS(ctx context.Context, secret bool) (model.ADFSConnection, error) {
	return ReadADFS(ctx, p.pool, secret)
}
func (p *PG) SaveADFS(ctx context.Context, c model.ADFSConnection, secret string) error {
	// Existing credentials stay bound to the original issuer and client registration.
	var n int64
	if c.Revision == 0 {
		if secret == "" && c.Protocol != "saml" {
			return errors.New("client secret required")
		}
		tag, err := p.pool.Exec(ctx, `INSERT INTO public.sso_adfs(config,client_secret,revision) VALUES($1,halocta_write_text('federation',$2),1) ON CONFLICT DO NOTHING`, c, secret)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
	} else {
		tag, err := p.pool.Exec(ctx, `UPDATE public.sso_adfs SET config=$1,client_secret=CASE WHEN $6 THEN '' ELSE coalesce(nullif(halocta_write_text('federation',$2),''),client_secret) END,revision=revision+1 WHERE singleton AND revision=$3 AND ($6 OR $2<>'' OR (config->>'issuer'=$4 AND config->>'client_id'=$5))`, c, secret, c.Revision, c.Issuer, c.ClientID, c.Protocol == "saml")
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
	}
	if n != 1 {
		return ErrADFSConflict
	}
	return nil
}
