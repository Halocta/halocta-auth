package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"halocta/internal/model"
)

// PG is the ConfigSource and AcctSink backed by the configuration database
// (deploy/postgres/schema.sql). Reads go to whatever node this pool points
// at — in production each tacacsd uses its local read replica for Load and
// the primary for WriteAcct (docs/design.md section 6.3).
type PG struct {
	pool *pgxpool.Pool
}

// OpenPG connects a pool and pings it.
func OpenPG(ctx context.Context, dsn string) (*PG, error) {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, fmt.Errorf("store: pg pool: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: pg ping: %w", err)
	}
	return &PG{pool: pool}, nil
}

// Close releases the pool.
func (p *PG) Close() { p.pool.Close() }

// Load reads the full configuration and the current version in one
// transaction, so users/devices/policies always come from one generation.
func (p *PG) LoadConfig(ctx context.Context) (model.Config, int64, error) {
	return p.loadConfig(ctx, false)
}

func (p *PG) LoadExportConfig(ctx context.Context) (model.Config, int64, error) {
	return p.loadConfig(ctx, true)
}

func (p *PG) loadConfig(ctx context.Context, includeDirectory bool) (model.Config, int64, error) {
	var cfg model.Config
	var version int64
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return cfg, 0, fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // read-only

	if err := tx.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM config_versions`).
		Scan(&version); err != nil {
		return cfg, 0, fmt.Errorf("store: version: %w", err)
	}

	{
		rows, err := tx.Query(ctx, `SELECT source,principal,username,login_name,disabled,expires_at,CASE WHEN $1 THEN email ELSE '' END,($1 AND email_manual) FROM directory_users WHERE $1 OR disabled OR expires_at IS NOT NULL ORDER BY source,principal`, includeDirectory)
		if err != nil {
			return cfg, 0, err
		}
		cfg.DirectoryUsers, err = pgx.CollectRows(rows, pgx.RowToStructByPos[model.DirectoryUser])
		if err != nil {
			return cfg, 0, err
		}
	}

	rows, err := tx.Query(ctx, `SELECT username, full_name, groups, password_hash, halocta_read_text('nt:'||username,nt_hash), halocta_read_text('local-factor:'||username,mfa_secret), disabled, tz, expires_at,email FROM users`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: users: %w", err)
	}
	for rows.Next() {
		var u model.User
		if err := rows.Scan(&u.Username, &u.FullName, &u.Groups, &u.Hash, &u.NTHash, &u.MFASecret, &u.Disabled, &u.TZ, &u.ExpiresAt, &u.Email); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: user row: %w", err)
		}
		cfg.Users = append(cfg.Users, u)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: users: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, "SELECT source, principal, halocta_read_text('factor:'||jsonb_build_array(source,principal)::text,active_secret) FROM mfa_accounts")
	if err != nil {
		return cfg, 0, err
	}
	for rows.Next() {
		var f model.ManagedFactor
		if err := rows.Scan(&f.Source, &f.Principal, &f.Secret); err != nil {
			rows.Close()
			return cfg, 0, err
		}
		cfg.ManagedFactors = append(cfg.ManagedFactors, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return cfg, 0, err
	}

	// User groups are part of the snapshot: a group's time zone resolves
	// its members' zone for time ranges set to the user's zone.
	rows, err = tx.Query(ctx, `SELECT name, parent, description, tz FROM user_groups ORDER BY name`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: user_groups: %w", err)
	}
	for rows.Next() {
		var g model.UserGroup
		if err := rows.Scan(&g.Name, &g.Parent, &g.Description, &g.TZ); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: user group row: %w", err)
		}
		cfg.UserGroups = append(cfg.UserGroups, g)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: user_groups: %w", rows.Err())
	}

	cfg.EndpointGroups, err = readEndpointGroups(ctx, tx)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: endpoint_groups: %w", err)
	}

	// By name: a row moves in the table whenever it is written — a key
	// changed, servers recorded — and the device list must not jump.
	rows, err = tx.Query(ctx, `SELECT `+deviceReadColumns+`, COALESCE(to_jsonb(d)->>'site',''), COALESCE(to_jsonb(d)->>'parent_device',''), COALESCE(to_jsonb(d)->>'vdom',''), COALESCE(to_jsonb(d)->>'address_description',''), to_jsonb(d)->'auth_protocols' FROM devices d ORDER BY name`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: devices: %w", err)
	}
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			rows.Close()
			return cfg, 0, err
		}
		cfg.Devices = append(cfg.Devices, d)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: devices: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, priority, enabled, match, allow, outputs FROM policies`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: policies: %w", err)
	}
	for rows.Next() {
		var p model.Policy
		var match, outputs []byte
		if err := rows.Scan(&p.Name, &p.Priority, &p.Enabled, &match, &p.Allow, &outputs); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: policy row: %w", err)
		}
		if err := json.Unmarshal(match, &p.Match); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: policy %s match: %w", p.Name, err)
		}
		if err := json.Unmarshal(outputs, &p.Outputs); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: policy %s outputs: %w", p.Name, err)
		}
		cfg.Policies = append(cfg.Policies, p)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: policies: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, type, url, bind_dn, halocta_read_text('ldap:'||name,bind_password), base_dn, user_filter, group_map, default_groups, start_tls, ca_cert, servers FROM identity_sources`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: identity_sources: %w", err)
	}
	for rows.Next() {
		var src model.IdentitySource
		var groupMap, servers []byte
		if err := rows.Scan(&src.Name, &src.Type, &src.URL, &src.BindDN, &src.BindPassword,
			&src.BaseDN, &src.UserFilter, &groupMap, &src.DefaultGroups, &src.StartTLS, &src.CACert, &servers); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: identity_source row: %w", err)
		}
		if len(groupMap) > 0 {
			if err := json.Unmarshal(groupMap, &src.GroupMap); err != nil {
				rows.Close()
				return cfg, 0, fmt.Errorf("store: identity_source %s group_map: %w", src.Name, err)
			}
		}
		if len(servers) > 0 {
			if err := json.Unmarshal(servers, &src.Servers); err != nil {
				rows.Close()
				return cfg, 0, fmt.Errorf("store: identity_source %s servers: %w", src.Name, err)
			}
		}
		cfg.IdentitySources = append(cfg.IdentitySources, src.WithLegacyTransport())
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: identity_sources: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, description, default_action, entries, builtin, platform FROM command_sets`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: command_sets: %w", err)
	}
	for rows.Next() {
		var cs model.CommandSet
		var entries []byte
		if err := rows.Scan(&cs.Name, &cs.Description, &cs.DefaultAction, &entries, &cs.Builtin, &cs.Platform); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: command_set row: %w", err)
		}
		if len(entries) > 0 {
			if err := json.Unmarshal(entries, &cs.Entries); err != nil {
				rows.Close()
				return cfg, 0, fmt.Errorf("store: command_set %s entries: %w", cs.Name, err)
			}
		}
		cfg.CommandSets = append(cfg.CommandSets, cs)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: command_sets: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, description, priv_lvl, command_set, idle_timeout, session_timeout, args, halocta_read_text('shell:'||name,enable_password), builtin FROM tacacs_profiles`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: tacacs_profiles: %w", err)
	}
	for rows.Next() {
		var pr model.TacacsProfile
		if err := rows.Scan(&pr.Name, &pr.Description, &pr.PrivLvl, &pr.CommandSet,
			&pr.IdleTimeout, &pr.SessionTimeout, &pr.Args, &pr.EnablePassword,
			&pr.Builtin); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: tacacs_profile row: %w", err)
		}
		cfg.TacacsProfiles = append(cfg.TacacsProfiles, pr)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: tacacs_profiles: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, description, vlan, session_timeout, filter_id, vendor_attributes, network_grant FROM radius_profiles`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: radius_profiles: %w", err)
	}
	for rows.Next() {
		var pr model.RadiusProfile
		if err := rows.Scan(&pr.Name, &pr.Description, &pr.VLAN, &pr.SessionTimeout, &pr.FilterID, &pr.VendorAttributes, &pr.RadiusNetworkGrant); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: radius_profile row: %w", err)
		}
		cfg.RadiusProfiles = append(cfg.RadiusProfiles, pr)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: radius_profiles: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, weekdays, start_time, end_time, tz FROM time_ranges`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: time_ranges: %w", err)
	}
	for rows.Next() {
		var tr model.TimeRange
		if err := rows.Scan(&tr.Name, &tr.Weekdays, &tr.Start, &tr.End, &tr.TZ); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: time_range row: %w", err)
		}
		cfg.TimeRanges = append(cfg.TimeRanges, tr)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: time_ranges: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT mac, name, description, groups, enabled, COALESCE(to_jsonb(e)->>'device_type','') FROM endpoints e`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: endpoints: %w", err)
	}
	for rows.Next() {
		var ep model.Endpoint
		if err := rows.Scan(&ep.MAC, &ep.Name, &ep.Description, &ep.Groups, &ep.Enabled, &ep.DeviceType); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: endpoint row: %w", err)
		}
		cfg.Endpoints = append(cfg.Endpoints, ep)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: endpoints: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, description, sources FROM identity_sequences ORDER BY name`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: identity sequences: %w", err)
	}
	for rows.Next() {
		var s model.IdentitySequence
		if err := rows.Scan(&s.Name, &s.Description, &s.Sources); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: identity sequence row: %w", err)
		}
		cfg.IdentitySequences = append(cfg.IdentitySequences, s)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: identity sequences: %w", rows.Err())
	}

	rows, err = tx.Query(ctx, `SELECT name, host, port, transport, severity, enabled FROM log_targets ORDER BY name`)
	if err != nil {
		return cfg, 0, fmt.Errorf("store: log targets: %w", err)
	}
	for rows.Next() {
		var lt model.LogTarget
		if err := rows.Scan(&lt.Name, &lt.Host, &lt.Port, &lt.Transport, &lt.Severity, &lt.Enabled); err != nil {
			rows.Close()
			return cfg, 0, fmt.Errorf("store: log target row: %w", err)
		}
		cfg.LogTargets = append(cfg.LogTargets, lt)
	}
	rows.Close()
	if rows.Err() != nil {
		return cfg, 0, fmt.Errorf("store: log targets: %w", rows.Err())
	}

	// The active identity sequence lives in the settings table (section
	// "identity"); empty means "first sequence", preserving the historic
	// behavior.
	var idSettings []byte
	_ = tx.QueryRow(ctx, `SELECT value FROM settings WHERE section = 'identity'`).Scan(&idSettings)
	var idSel struct {
		DefaultSequence string `json:"default_sequence"`
	}
	if json.Unmarshal(idSettings, &idSel) == nil {
		cfg.IdentityDefault = idSel.DefaultSequence
	}
	for section, dest := range map[string]any{"mfa-protocols": &cfg.MFAProtocols, "access-points": &cfg.AccessPoints, "portal": &cfg.Portal, "portal-page": &cfg.PortalPage} {
		var data []byte
		err = tx.QueryRow(ctx, `SELECT value FROM settings WHERE section=$1`, section).Scan(&data)
		if err == pgx.ErrNoRows {
			continue
		}
		if err != nil {
			return cfg, 0, err
		}
		if err := json.Unmarshal(data, dest); err != nil {
			return cfg, 0, err
		}
	}
	var radiusSettings []byte
	_ = tx.QueryRow(ctx, `SELECT value FROM settings WHERE section = 'radius'`).Scan(&radiusSettings)
	var radius struct {
		Dictionary model.RadiusDictionary     `json:"vendor_dictionary"`
		Mappings   model.RadiusAccessMappings `json:"access_mappings"`
	}
	if json.Unmarshal(radiusSettings, &radius) == nil {
		cfg.RadiusDictionary = radius.Dictionary
		cfg.RadiusAccessMappings = radius.Mappings
	}

	if err := tx.Commit(ctx); err != nil {
		return cfg, 0, fmt.Errorf("store: commit: %w", err)
	}
	return cfg, version, nil
}

// WriteAcct batch-loads accounting events with COPY.
func (p *PG) WriteAcct(ctx context.Context, events []model.AcctEvent) error {
	return copyAcct(ctx, p.pool, "", events)
}
