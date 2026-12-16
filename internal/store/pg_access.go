package store

import (
	"context"

	"halocta/internal/model"
)

// LoadAccessConfig reads one consistent projection of the policy configuration.
// It deliberately never selects user credentials, NAS secrets or enable passwords.
func (p *PG) LoadAccessConfig(ctx context.Context) (model.Config, int64, error) {
	var config model.Config
	var version int64
	err := p.pool.QueryRow(ctx, `
	SELECT COALESCE((SELECT MAX(version) FROM config_versions),0),
	jsonb_build_object(
	  'devices', (SELECT jsonb_agg(d ORDER BY name) FROM (SELECT name, ip, groups, vendor, to_jsonb(dev)->>'site' AS site, to_jsonb(dev)->>'parent_device' AS parent_device, to_jsonb(dev)->>'vdom' AS vdom, to_jsonb(dev)->>'address_description' AS address_description, to_jsonb(dev)->'auth_protocols' AS auth_protocols FROM devices dev) d),
	  'policies', (SELECT jsonb_agg(p) FROM (SELECT name, priority, enabled, match, allow, outputs FROM policies) p),
	  'command_sets', (SELECT jsonb_agg(c ORDER BY name) FROM (SELECT name, description, default_action, entries, builtin, platform FROM command_sets) c),
	  'tacacs_profiles', (SELECT jsonb_agg(t ORDER BY name) FROM (SELECT name, description, priv_lvl, command_set, idle_timeout, session_timeout, args, builtin FROM tacacs_profiles) t),
	  'radius_profiles', (SELECT jsonb_agg(to_jsonb(r) - 'network_grant' || r.network_grant ORDER BY name) FROM
	      (SELECT name, description, vlan, session_timeout, filter_id, vendor_attributes, network_grant FROM radius_profiles) r),
	  'time_ranges', (SELECT jsonb_agg(t) FROM (SELECT name, weekdays, start_time AS start, end_time AS "end", tz FROM time_ranges) t),
	  'portal', (SELECT value FROM settings WHERE section = 'portal'))`).Scan(&version, &config)
	return config, version, err
}
