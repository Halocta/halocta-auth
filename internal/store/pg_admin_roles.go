package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"halocta/internal/model"
)

// AdminRole contains only management-plane capabilities. It is never part
// of a downloadable network configuration or a node's policy snapshot.
type AdminRole struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Permissions []string `json:"permissions"`
	Builtin     bool     `json:"builtin"`
	Revision    int64    `json:"revision"`
	Assigned    int      `json:"assigned"`
}

type AdminScope struct {
	Sites        []string   `json:"sites"`
	Portals      []string   `json:"portals"`
	GlobalAccess bool       `json:"global_access"`
	ValidUntil   *time.Time `json:"valid_until,omitempty"`
}

var (
	ErrRoleRevision = errors.New("角色已变更，请刷新后重新核对权限")
	ErrRoleInUse    = errors.New("角色仍有关联管理员，请先调整这些账号的角色")
	ErrRoleScope    = errors.New("请选择有效的站点、门户和授权期限")
)

func (p *PG) ListAdminRoles(ctx context.Context) ([]AdminRole, error) {
	rows, err := p.pool.Query(ctx, `SELECT r.id,r.name,r.description,r.permissions,r.revision,count(b.username)
		FROM admin_roles r LEFT JOIN admin_role_bindings b ON b.role_id=r.id
		GROUP BY r.id ORDER BY lower(r.name),r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var roles []AdminRole
	for rows.Next() {
		var r AdminRole
		if err := rows.Scan(&r.ID, &r.Name, &r.Description, &r.Permissions, &r.Revision, &r.Assigned); err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	return roles, rows.Err()
}

const adminScopeColumns = `b.global_access, b.valid_until, b.portals,
	ARRAY(SELECT site FROM admin_role_sites AS s WHERE s.username=b.username ORDER BY site)`

func (p *PG) AdminRoleBindings(ctx context.Context) (map[string]AdminScope, error) {
	rows, err := p.pool.Query(ctx, `SELECT b.username,`+adminScopeColumns+` FROM admin_role_bindings b`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]AdminScope)
	for rows.Next() {
		var user string
		var s AdminScope
		if err := rows.Scan(&user, &s.GlobalAccess, &s.ValidUntil, &s.Portals, &s.Sites); err != nil {
			return nil, err
		}
		out[user] = s
	}
	return out, rows.Err()
}

// Use a single statement for role, binding and expiry. Deleted sites never
// become wildcards, including when the last assigned site is removed.
func (p *PG) ResolveAdminRole(ctx context.Context, username, id string) (AdminRole, AdminScope, error) {
	var r AdminRole
	var s AdminScope
	err := p.pool.QueryRow(ctx, `SELECT r.id,r.name,r.permissions,r.revision,`+adminScopeColumns+`
		FROM admin_role_bindings b
		JOIN admin_roles r ON r.id=b.role_id
		JOIN admin_accounts a ON a.username=b.username AND a.role=b.role_id AND a.source='local'
		WHERE b.username=$1 AND b.role_id=$2 AND (b.valid_until IS NULL OR b.valid_until>now())`, username, id).
		Scan(&r.ID, &r.Name, &r.Permissions, &r.Revision, &s.GlobalAccess, &s.ValidUntil, &s.Portals, &s.Sites)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return r, s, err
}

// SaveAdminRole serializes publication and assignment. Role edits and their
// audit records commit together, independently of network config_versions.
func (p *PG) SaveAdminRole(ctx context.Context, actor string, next AdminRole, remove bool) (AdminRole, error) {
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE admin_accounts IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		var previous AdminRole
		action := "admin.role.create"
		if next.Revision == 0 && !remove {
			err := tx.QueryRow(ctx, `INSERT INTO admin_roles (id,name,description,permissions)
				VALUES ($1,$2,$3,$4) RETURNING revision`, next.ID, next.Name, next.Description, next.Permissions).Scan(&next.Revision)
			if err != nil {
				return err
			}
		} else {
			previous.ID = next.ID
			err := tx.QueryRow(ctx, `SELECT name,description,permissions,revision,
				(SELECT count(*) FROM admin_role_bindings WHERE role_id=$1)
				FROM admin_roles WHERE id=$1 FOR UPDATE`, next.ID).
				Scan(&previous.Name, &previous.Description, &previous.Permissions, &previous.Revision, &previous.Assigned)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if previous.Revision != next.Revision {
				return ErrRoleRevision
			}
			next.Assigned = previous.Assigned
			if remove {
				if previous.Assigned > 0 {
					return ErrRoleInUse
				}
				action = "admin.role.delete"
				if _, err := tx.Exec(ctx, `DELETE FROM admin_roles WHERE id=$1`, next.ID); err != nil {
					return err
				}
			} else {
				action = "admin.role.update"
				err = tx.QueryRow(ctx, `UPDATE admin_roles SET name=$2,description=$3,permissions=$4,revision=revision+1
					WHERE id=$1 RETURNING revision`, next.ID, next.Name, next.Description, next.Permissions).Scan(&next.Revision)
				if err != nil {
					return err
				}
				if !slices.Equal(previous.Permissions, next.Permissions) {
					if _, err := tx.Exec(ctx, `DELETE FROM admin_sessions USING admin_role_bindings b
						WHERE admin_sessions.username=b.username AND b.role_id=$1`, next.ID); err != nil {
						return err
					}
				}
			}
		}
		detail := map[string]any{"id": next.ID}
		if action != "admin.role.create" {
			detail["before"] = previous
		}
		if !remove {
			detail["after"] = next
		}
		_, err := tx.Exec(ctx, `INSERT INTO admin_audit(username,action,detail) VALUES ($1,$2,$3)`, actor, action, detail)
		return err
	})
	var dbErr *pgconn.PgError
	if errors.As(err, &dbErr) && dbErr.Code == "23505" {
		return next, ErrObjectExists
	}
	return next, err
}

func bindAdminScope(ctx context.Context, tx pgx.Tx, username, role string, scope AdminScope, revision int64) error {
	if _, err := tx.Exec(ctx, `DELETE FROM admin_role_bindings WHERE username=$1`, username); err != nil {
		return err
	}
	if !strings.HasPrefix(role, "custom_") {
		return nil
	}
	if scope.Portals == nil {
		scope.Portals = []string{}
	}
	if len(scope.Portals) > 0 {
		var portal model.PortalSettings
		if err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE section='portal'`).Scan(&portal); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		for _, id := range scope.Portals {
			if id != "default" && (!model.ValidPortalAppScope(id) || !slices.ContainsFunc(portal.Portals, func(p model.PortalSettings) bool { return p.AppScope == id })) {
				return ErrRoleScope
			}
		}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO admin_role_bindings(username,role_id,global_access,portals,valid_until)
		SELECT $1,id,$3,$4,$5 FROM admin_roles WHERE id=$2 AND revision=$6`, username, role, scope.GlobalAccess, scope.Portals, scope.ValidUntil, revision)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrRoleRevision
	}
	tag, err = tx.Exec(ctx, `INSERT INTO admin_role_sites(username,site) SELECT $1,name FROM sites
		WHERE name=ANY($2::text[]) AND name NOT IN ('','-')`, username, scope.Sites)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(scope.Sites)) {
		return ErrRoleScope
	}
	return nil
}
