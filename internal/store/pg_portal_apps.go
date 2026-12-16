package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
)

var ErrPortalSecretRequired = errors.New("首次登记或更换应用标识时需要填写新的应用密钥")
var ErrPortalAppScope = errors.New("门户应用标识已失效或重复，请刷新门户列表后重试")

func (p *PG) PortalApps(ctx context.Context, site string) (map[string]model.PortalApp, error) {
	return p.readPortalApps(ctx, site, `SELECT a.provider, a.organization, a.client_id,
		halocta_read_text('portal:'||a.provider,a.secret) FROM site_portal_apps a WHERE a.site=$1`)
}

// PortalProfileApps never merges a named portal's login credentials with
// the default portal. The default table remains readable by older servers.
func (p *PG) PortalProfileApps(ctx context.Context, site string) (map[string]model.PortalApp, error) {
	return p.readPortalApps(ctx, site, `SELECT a.portal_id||':'||a.provider, a.organization, a.client_id,
		halocta_read_text('portal-profile:'||a.portal_id||':'||a.provider,a.secret)
		FROM site_portal_profile_apps a WHERE a.site=$1`)
}

func (p *PG) readPortalApps(ctx context.Context, site, query string) (map[string]model.PortalApp, error) {
	rows, err := p.pool.Query(ctx, query, site)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	apps := map[string]model.PortalApp{}
	for rows.Next() {
		var provider string
		var app model.PortalApp
		if err := rows.Scan(&provider, &app.Organization, &app.ClientID, &app.Secret); err != nil {
			return nil, err
		}
		apps[provider] = app
	}
	return apps, rows.Err()
}

func (p *PG) SavePortalProfileApp(ctx context.Context, site, scope, provider string, app model.PortalApp) error {
	if !model.ValidPortalAppScope(scope) {
		return ErrPortalAppScope
	}
	if !app.ValidIDs(provider) {
		return errors.New("invalid portal application identifiers")
	}
	return p.withWrite(ctx, "portal application: "+site+" "+scope+" "+provider, func(tx pgx.Tx) error {
		// Check after acquiring the same configuration lock as portal deletion.
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM sites WHERE name=$1)
			AND EXISTS(SELECT FROM settings WHERE section='portal'
				AND value->'portals' @> jsonb_build_array(jsonb_build_object('app_scope',$2::text)))`,
			site, scope).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if app.Secret == "" {
			var matches bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM site_portal_profile_apps
				WHERE site=$1 AND portal_id=$2 AND provider=$3 AND organization=$4 AND client_id=$5)`,
				site, scope, provider, app.Organization, app.ClientID).Scan(&matches); err != nil {
				return err
			}
			if !matches {
				return ErrPortalSecretRequired
			}
			return nil
		}
		_, err := tx.Exec(ctx, `INSERT INTO site_portal_profile_apps(site,portal_id,provider,organization,client_id,secret)
			VALUES ($1,$2,$3,$4,$5,halocta_write_text('portal-profile:'||$2||':'||$3,$6))
			ON CONFLICT (site,portal_id,provider) DO UPDATE SET organization=EXCLUDED.organization,
				client_id=EXCLUDED.client_id,secret=EXCLUDED.secret`, site, scope, provider, app.Organization, app.ClientID, app.Secret)
		return err
	})
}

// PutPortalSettings returns the IDs from the same write transaction. A
// subsequent GET could otherwise pick up another administrator's edit.
func (p *PG) PutPortalSettings(ctx context.Context, raw json.RawMessage) (json.RawMessage, error) {
	var saved json.RawMessage
	err := p.withWrite(ctx, "setting portal", func(tx pgx.Tx) error {
		var portal model.PortalSettings
		if err := json.Unmarshal(raw, &portal); err != nil {
			return err
		}
		var err error
		saved, err = writePortalSettings(ctx, tx, portal, false)
		return err
	})
	if err != nil {
		return nil, err
	}
	return saved, nil
}

// All callers hold configWriteLock. The ID is independent of the editable
// URL and name. Old clients that omit it keep the existing URL's identity.
func writePortalSettings(ctx context.Context, tx pgx.Tx, portal model.PortalSettings, restoring bool) (json.RawMessage, error) {
	if err := validatePortalSettings(ctx, tx, portal); err != nil {
		return nil, err
	}
	var prior model.PortalSettings
	err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE section='portal' FOR UPDATE`).Scan(&prior)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	byPath, existing := map[string]string{}, map[string]bool{}
	for _, previous := range prior.Portals {
		if model.ValidPortalAppScope(previous.AppScope) {
			byPath[previous.PortalPath] = previous.AppScope
			existing[previous.AppScope] = true
		}
	}
	portal.Portals = slices.Clone(portal.Portals)
	// An explicit ID follows a rename, even if a new portal takes the old
	// URL in the same save. Only unclaimed paths are legacy references.
	claimed := make(map[string]bool, len(portal.Portals))
	for _, profile := range portal.Portals {
		if profile.AppScope != "" {
			claimed[profile.AppScope] = true
		}
	}
	keep := make([]string, 0, len(portal.Portals))
	for i := range portal.Portals {
		profile := &portal.Portals[i]
		scope := profile.AppScope
		if scope == "" {
			if previous := byPath[profile.PortalPath]; !claimed[previous] {
				scope = previous
			}
		} else if !existing[scope] {
			if !restoring {
				return nil, ErrPortalAppScope
			}
			// A backup from another installation cannot claim local secrets.
			scope = ""
		}
		if scope == "" {
			var id [16]byte
			rand.Read(id[:])
			scope = hex.EncodeToString(id[:])
		}
		profile.AppScope = scope
		keep = append(keep, scope)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM site_portal_profile_apps WHERE NOT (portal_id=ANY($1::text[]))`, keep); err != nil {
		return nil, err
	}
	var saved json.RawMessage
	err = tx.QueryRow(ctx, `INSERT INTO settings(section,value,updated_at) VALUES ('portal',$1,now())
		ON CONFLICT(section) DO UPDATE SET value=excluded.value,updated_at=now() RETURNING value`, portal).Scan(&saved)
	return saved, err
}

func (p *PG) SavePortalApp(ctx context.Context, site, provider string, app model.PortalApp) error {
	if !app.ValidIDs(provider) {
		return errors.New("invalid site portal application identifiers")
	}
	return p.withWrite(ctx, "site portal application: "+site+" "+provider, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sites WHERE name=$1)`, site).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if app.Secret == "" {
			var matches bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM site_portal_apps WHERE site=$1 AND provider=$2 AND organization=$3 AND client_id=$4)`, site, provider, app.Organization, app.ClientID).Scan(&matches)
			if err != nil {
				return err
			}
			if !matches {
				return ErrPortalSecretRequired
			}
			return nil
		}
		_, err := tx.Exec(ctx, `INSERT INTO site_portal_apps(site,provider,organization,client_id,secret) VALUES ($1,$2,$3,$4,halocta_write_text('portal:'||$2,$5))
   ON CONFLICT (site,provider) DO UPDATE SET organization=EXCLUDED.organization,client_id=EXCLUDED.client_id,secret=EXCLUDED.secret`, site, provider, app.Organization, app.ClientID, app.Secret)
		return err
	})
}
