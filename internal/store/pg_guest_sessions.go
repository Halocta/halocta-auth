package store

import (
	"context"

	"halocta/internal/model"
)

// GuestSessionScope checks the live enrollments and portal identities against
// the same configuration version. Guest data never enters this query.
func (p *PG) GuestSessionScope(ctx context.Context, hashes []string) (model.PortalSettings, int64, map[string]string, error) {
	var portal model.PortalSettings
	var version int64
	var eligible map[string]string
	err := p.pool.QueryRow(ctx, `
		SELECT COALESCE((SELECT value FROM settings WHERE section='portal'),'{}'::jsonb),
			COALESCE((SELECT MAX(version) FROM config_versions),0),
			COALESCE((SELECT jsonb_object_agg(token_hash,site) FROM nodes
				WHERE token_hash=ANY($1::text[]) AND token_hash<>'' AND NOT disabled
				AND 'radius'=ANY(services) AND ($2::text[] IS NULL OR site=ANY($2))), '{}'::jsonb)`,
		hashes, managementSites(ctx)).Scan(&portal, &version, &eligible)
	return portal, version, eligible, err
}
