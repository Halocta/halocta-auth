package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
)

var ErrPortalPassExists = errors.New("该站点已有同名访客账号，请更换账号或先撤销原账号")
var ErrPortalPassInvalid = errors.New("访客账号、连接时长或到期时间无效")

// ListPortalPasses is the management view. Expired accounts stay visible
// for revocation. The query never fetches or decrypts a password verifier.
func (p *PG) ListPortalPasses(ctx context.Context, site string) ([]model.PortalPass, error) {
	var exists bool
	if err := p.pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM sites WHERE name=$1)", site).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNotFound
	}
	rows, err := p.pool.Query(ctx, `SELECT username, minutes, expires_at FROM site_portal_passes
		WHERE site=$1 ORDER BY expires_at DESC, username`, site)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.PortalPass, error) {
		var pass model.PortalPass
		err := row.Scan(&pass.Username, &pass.Minutes, &pass.ExpiresAt)
		return pass, err
	})
}

// Recheck the node token and service assignment in the same query that
// reads credentials, even if they changed while a node was long-polling.
func (p *PG) ActivePortalPasses(ctx context.Context, site, tokenHash string) ([]model.PortalPass, error) {
	rows, err := p.pool.Query(ctx, `SELECT username, minutes, expires_at,
			halocta_read_text('portal-pass:'||id::text, password_hash)
		FROM site_portal_passes WHERE site=$1 AND expires_at>statement_timestamp()
		AND EXISTS (SELECT FROM nodes WHERE site=$1 AND token_hash=$2 AND token_hash<>''
			AND NOT disabled AND 'radius'=ANY(services)) ORDER BY username`, site, tokenHash)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (model.PortalPass, error) {
		var pass model.PortalPass
		err := row.Scan(&pass.Username, &pass.Minutes, &pass.ExpiresAt, &pass.Hash)
		return pass, err
	})
}

func (p *PG) CreatePortalPass(ctx context.Context, site string, pass model.PortalPass) error {
	return p.withWrite(ctx, "issue Portal pass: "+site, func(tx pgx.Tx) error {
		if pass.Validate(time.Now()) != nil || !strings.HasPrefix(pass.Hash, "$argon2id$") {
			return ErrPortalPassInvalid
		}
		var exists, created bool
		err := tx.QueryRow(ctx, `WITH target AS (
				SELECT name,gen_random_uuid() AS id FROM sites WHERE name=$1
			), issued AS (
				INSERT INTO site_portal_passes(site,username,id,password_hash,minutes,expires_at)
				SELECT name,$2,id,halocta_write_text('portal-pass:'||id::text,$3),$4,$5 FROM target
				ON CONFLICT (site,username) DO NOTHING RETURNING 1
			) SELECT EXISTS(SELECT FROM target), EXISTS(SELECT FROM issued)`,
			site, pass.Username, pass.Hash, pass.Minutes, pass.ExpiresAt).Scan(&exists, &created)
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if !created {
			return ErrPortalPassExists
		}
		return nil
	})
}

func (p *PG) RevokePortalPass(ctx context.Context, site, username string) error {
	return p.withWrite(ctx, "revoke Portal pass: "+site, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, "DELETE FROM site_portal_passes WHERE site=$1 AND username=$2", site, username)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}
