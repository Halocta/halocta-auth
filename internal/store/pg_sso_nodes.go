package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrGlobalSiteProtected = errors.New("The global site cannot be deleted")
	ErrSSOGlobalOnly       = errors.New("Single sign-on is available only at the global site")
	ErrSSOPlacementInUse   = errors.New("Disable single sign-on before moving this node out of the global site")
)

type SSORole struct {
	Target       string     `json:"target"`
	DBRole       string     `json:"db_role,omitempty"`
	Enabled      bool       `json:"enabled"`
	Seen         *time.Time `json:"last_seen"`
	NodeDisabled bool       `json:"node_disabled"`
	KeyMatches   bool       `json:"key_matches"`
	Site         string     `json:"site"`
	Host         string     `json:"host"`
}

// All three metadata tables enforce PRIMARY KEY (singleton) CHECK (singleton).
// Make that cardinality explicit before the first database statistics exist.
// Cross joins still return no roles when the installation is incomplete.
const ssoRolesSQL = `SELECT r.target, r.db_role::text, r.enabled, r.last_seen, coalesce(n.disabled,false),
        coalesce(key_fingerprint=(SELECT fingerprint FROM sso_cluster_trust WHERE singleton),false),
        coalesce(CASE WHEN r.target='management' OR r.on_management_host THEN m.site WHEN r.site_node IS NOT NULL THEN n.site ELSE g.site END,''),
        CASE WHEN r.target='management' OR r.on_management_host OR r.site_node=h.agent_node THEN 'management' ELSE r.target END
        FROM sso_node_roles r
        CROSS JOIN (SELECT site FROM management_node_placement WHERE singleton LIMIT 1) m
        CROSS JOIN (SELECT site FROM deployment_global_site WHERE singleton LIMIT 1) g
        CROSS JOIN (SELECT agent_node FROM management_host WHERE singleton LIMIT 1) h
        LEFT JOIN nodes n ON n.id=r.site_node ORDER BY r.target`

func (p *PG) SSORoles(ctx context.Context) ([]SSORole, error) {
	rows, e := p.pool.Query(ctx, ssoRolesSQL)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SSORole])
}
func (p *PG) AssignSSORole(ctx context.Context, target, site string, requestedSite *string, on bool) error {
	if !on {
		tag, e := p.pool.Exec(ctx, "UPDATE sso_node_roles SET enabled=false WHERE target=$1", target)
		if e == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return e
	}
	if requestedSite != nil {
		var valid bool
		if err := p.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM deployment_global_site WHERE site=$1)`, *requestedSite).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return ErrSSOGlobalOnly
		}
	}
	return enableSSORole(ctx, p.pool, target, site)
}

func enableSSORole(ctx context.Context, db interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, target, nodeID string) error {
	var key [12]byte
	if _, e := rand.Read(key[:]); e != nil {
		return e
	}
	tag, e := db.Exec(ctx, `INSERT INTO sso_node_roles(target,site_node,db_role,enabled) SELECT $1,nullif($2,''),$3,true WHERE $2='' OR EXISTS(SELECT 1 FROM nodes WHERE id=$2 AND NOT disabled) ON CONFLICT(target) DO UPDATE SET enabled=true`, target, nodeID, "halocta_sso_"+hex.EncodeToString(key[:]))
	var pgErr *pgconn.PgError
	if errors.As(e, &pgErr) && pgErr.ConstraintName == "sso_global_site_only" {
		return ErrSSOGlobalOnly
	}
	if e == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return e
}
