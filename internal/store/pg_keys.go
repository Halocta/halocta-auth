package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"halocta/internal/model"
)

// Devices, their keys and how the platform logs in to them
// (docs/design.md section 3.3).

const (
	deviceColumns = "name, ip, groups, radius_secret, tacacs_key, vendor, " +
		"tacacs_key_set_at, tacacs_key_prev, tacacs_key_prev_until, tacacs_key_switched_at, " +
		"tacacs_key_saved_at, radius_secret_set_at, management, " +
		"tacacs_key_error, tacacs_key_attempts, tacacs_key_tried_at"
	deviceWriteColumns = deviceColumns + ", site, parent_device, vdom, address_description, auth_protocols"
	deviceReadColumns  = "name, ip, groups, halocta_read_text('radius:'||name,radius_secret), halocta_read_text('tacacs:'||name,tacacs_key), vendor, " +
		"tacacs_key_set_at, halocta_read_text('tacacs:'||name,tacacs_key_prev), tacacs_key_prev_until, tacacs_key_switched_at, " +
		"tacacs_key_saved_at, radius_secret_set_at, management, tacacs_key_error, tacacs_key_attempts, tacacs_key_tried_at"
	devicePlaceholders = "$1,$2,$3,halocta_write_text('radius:'||$1,$4),halocta_write_text('tacacs:'||$1,$5),$6,$7,halocta_write_text('tacacs:'||$1,$8),$9,$10,$11,$12,$13::jsonb,$14,$15,$16,NULLIF($17,''),NULLIF($18,''),$19,$20,$21"
	insertDeviceSQL    = "INSERT INTO devices (" + deviceWriteColumns + ") VALUES (" + devicePlaceholders + ")"
	deviceUpdates      = "ip = EXCLUDED.ip, groups = EXCLUDED.groups, " +
		"radius_secret = EXCLUDED.radius_secret, tacacs_key = EXCLUDED.tacacs_key, vendor = EXCLUDED.vendor, " +
		"tacacs_key_set_at = EXCLUDED.tacacs_key_set_at, tacacs_key_prev = EXCLUDED.tacacs_key_prev, " +
		"tacacs_key_prev_until = EXCLUDED.tacacs_key_prev_until, " +
		"tacacs_key_switched_at = EXCLUDED.tacacs_key_switched_at, tacacs_key_saved_at = EXCLUDED.tacacs_key_saved_at, " +
		"radius_secret_set_at = EXCLUDED.radius_secret_set_at, management = EXCLUDED.management, " +
		"tacacs_key_error = EXCLUDED.tacacs_key_error, tacacs_key_attempts = EXCLUDED.tacacs_key_attempts, " +
		"tacacs_key_tried_at = EXCLUDED.tacacs_key_tried_at, site = EXCLUDED.site, parent_device = EXCLUDED.parent_device, vdom = EXCLUDED.vdom, address_description = EXCLUDED.address_description, auth_protocols = EXCLUDED.auth_protocols"
)

// optTime is t for the database: NULL when it is zero.
func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// timeOf is the time a nullable column holds; zero for NULL.
func timeOf(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

// deviceValues are a device's columns in the order of deviceColumns.
func deviceValues(d model.Device) []any {
	setAt, radiusSetAt := any(nil), any(nil)
	// NOT NULL columns: the empty answer, never NULL.
	previous, errorText, attempts := "", "", 0
	var prevUntil, switchedAt, savedAt, triedAt any
	if d.TacacsKeyInfo != nil {
		setAt = optTime(d.TacacsKeyInfo.SetAt)
		if r := d.TacacsKeyInfo.Rotation; r != nil {
			previous, errorText, attempts = r.Previous, r.Error, r.Attempts
			prevUntil, switchedAt, savedAt, triedAt = optTime(r.PreviousUntil), optTime(r.SwitchedAt), optTime(r.SavedAt), optTime(r.TriedAt)
		}
	}
	if d.RadiusSecretInfo != nil {
		radiusSetAt = optTime(d.RadiusSecretInfo.SetAt)
	}
	management := []byte("{}")
	if d.Management != nil {
		if raw, err := json.Marshal(d.Management); err == nil {
			management = raw
		}
	}
	groups := d.Groups
	if groups == nil {
		groups = []string{}
	}
	return []any{
		d.Name, d.IP, groups, d.RadiusSecret, d.TacacsKey, d.Vendor,
		setAt, previous, prevUntil, switchedAt, savedAt, radiusSetAt, management,
		errorText, attempts, triedAt, d.Site, d.ParentDevice, d.VDOM, d.AddressDescription, d.AuthProtocols,
	}
}

// scanDevice reads a device's columns in the order of deviceColumns.
func scanDevice(row pgx.Row) (model.Device, error) {
	var d model.Device
	var setAt, prevUntil, switchedAt, savedAt, radiusSetAt, triedAt *time.Time
	var previous, errorText string
	var attempts int
	var management []byte
	err := row.Scan(&d.Name, &d.IP, &d.Groups, &d.RadiusSecret, &d.TacacsKey, &d.Vendor,
		&setAt, &previous, &prevUntil, &switchedAt, &savedAt, &radiusSetAt, &management,
		&errorText, &attempts, &triedAt, &d.Site, &d.ParentDevice, &d.VDOM, &d.AddressDescription, &d.AuthProtocols)
	if err != nil {
		return d, fmt.Errorf("store: device row: %w", err)
	}
	var rotation *model.KeyRotation
	if previous != "" || prevUntil != nil || switchedAt != nil || savedAt != nil || errorText != "" || triedAt != nil {
		rotation = &model.KeyRotation{
			Previous: previous, PreviousUntil: timeOf(prevUntil),
			SwitchedAt: timeOf(switchedAt), SavedAt: timeOf(savedAt),
			Error: errorText, Attempts: attempts, TriedAt: timeOf(triedAt),
		}
	}
	if setAt != nil || rotation != nil {
		d.TacacsKeyInfo = &model.KeyInfo{SetAt: timeOf(setAt), Rotation: rotation}
	}
	if radiusSetAt != nil {
		d.RadiusSecretInfo = &model.KeyInfo{SetAt: *radiusSetAt}
	}
	if len(management) > 0 && string(management) != "{}" {
		var m model.DeviceManagement
		if err := json.Unmarshal(management, &m); err != nil {
			return d, fmt.Errorf("store: device %s management: %w", d.Name, err)
		}
		d.Management = &m
	}
	return d, nil
}

// ManagementProfile is an account the platform logs in to devices with,
// to change their keys for them. The passwords are secrets: whoever
// lists profiles shows whether one is set, never its value.
type ManagementProfile struct {
	Name           string    `json:"name"`
	Username       string    `json:"username"`
	Password       string    `json:"password,omitempty"`
	EnablePassword string    `json:"enable_password,omitempty"`
	CreatedAt      time.Time `json:"created_at,omitzero"`
}

// ErrProfileInUse says a management profile is named by devices.
var ErrProfileInUse = errors.New("store: management profile is used by devices")

// ListProfiles returns every management profile, oldest first.
func (p *PG) ListProfiles(ctx context.Context) ([]ManagementProfile, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT name, username, halocta_read_text('profile:'||name,password), halocta_read_text('enable:'||name,enable_password), created_at FROM management_profiles ORDER BY created_at, name`)
	if err != nil {
		return nil, fmt.Errorf("store: list management profiles: %w", err)
	}
	defer rows.Close()
	var out []ManagementProfile
	for rows.Next() {
		var m ManagementProfile
		if err := rows.Scan(&m.Name, &m.Username, &m.Password, &m.EnablePassword, &m.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: management profile row: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Profile is one management profile with its passwords, to log in with;
// ErrNotFound when there is none by that name.
func (p *PG) Profile(ctx context.Context, name string) (ManagementProfile, error) {
	var m ManagementProfile
	err := p.pool.QueryRow(ctx,
		`SELECT name, username, halocta_read_text('profile:'||name,password), halocta_read_text('enable:'||name,enable_password), created_at FROM management_profiles WHERE name = $1`, name).
		Scan(&m.Name, &m.Username, &m.Password, &m.EnablePassword, &m.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return m, ErrNotFound
	}
	if err != nil {
		return m, fmt.Errorf("store: management profile: %w", err)
	}
	return m, nil
}

// UpsertProfile stores a management profile. A blank password keeps the
// one it has: a form that shows none of it sends none.
func (p *PG) UpsertProfile(ctx context.Context, m ManagementProfile) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO management_profiles (name, username, password, enable_password)
		VALUES ($1, $2, halocta_write_text('profile:'||$1,$3), halocta_write_text('enable:'||$1,$4))
		ON CONFLICT (name) DO UPDATE SET
			username = EXCLUDED.username,
			password = CASE WHEN EXCLUDED.password = '' THEN management_profiles.password ELSE EXCLUDED.password END,
			enable_password = CASE WHEN EXCLUDED.enable_password = '' THEN management_profiles.enable_password ELSE EXCLUDED.enable_password END`,
		m.Name, m.Username, m.Password, m.EnablePassword)
	if err != nil {
		return fmt.Errorf("store: upsert management profile: %w", err)
	}
	return nil
}

// DeleteProfile removes a management profile; ErrNotFound when there is
// none by that name, ErrProfileInUse while devices name it.
func (p *PG) DeleteProfile(ctx context.Context, name string) error {
	err := p.pool.QueryRow(ctx, `SELECT 1 FROM devices WHERE management->>'profile' = $1 LIMIT 1`, name).
		Scan(new(int))
	if err == nil {
		return ErrProfileInUse
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("store: delete management profile: %w", err)
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM management_profiles WHERE name = $1`, name)
	if err != nil {
		return fmt.Errorf("store: delete management profile: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// KeyActivity is what the authentication log says about a device's keys
// since a time.
type KeyActivity struct {
	// LastCurrent is when the device last sent with its current key;
	// LastPrevious, with the one before it (zero: never in that time).
	LastCurrent  time.Time
	LastPrevious time.Time
	// Servers are the platform addresses the device sent to.
	Servers []string
}

// KeyActivity summarizes the authentication log by device address since
// a time: which key each device sent with, and to which of the platform's
// addresses. It is how a change of key is followed: a device that has
// sent with the new one has been given it.
func (p *PG) KeyActivity(ctx context.Context, since time.Time) (map[string]KeyActivity, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT nas_ip, key_used, server, max(ts) FROM authn_logs
		WHERE ts > $1 AND nas_ip <> ''
		GROUP BY 1, 2, 3`, since)
	if err != nil {
		return nil, fmt.Errorf("store: key activity: %w", err)
	}
	defer rows.Close()
	out := map[string]KeyActivity{}
	for rows.Next() {
		var nas, used, server string
		var last time.Time
		if err := rows.Scan(&nas, &used, &server, &last); err != nil {
			return nil, fmt.Errorf("store: key activity row: %w", err)
		}
		a := out[nas]
		if used == "previous" {
			if last.After(a.LastPrevious) {
				a.LastPrevious = last
			}
		} else if last.After(a.LastCurrent) {
			a.LastCurrent = last
		}
		if server != "" {
			known := false
			for _, s := range a.Servers {
				known = known || s == server
			}
			if !known {
				a.Servers = append(a.Servers, server)
			}
		}
		out[nas] = a
	}
	return out, rows.Err()
}

// deviceWrite runs one change to a device over a configuration write:
// nodes get the new snapshot with it.
func (p *PG) deviceWrite(ctx context.Context, what, name string, fn func(tx pgx.Tx) error) error {
	return p.withWrite(ctx, what+": "+name, fn)
}

// touched says whether an UPDATE found the device.
func touched(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return fmt.Errorf("store: device key: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateTacacsKey opens a change of key for a device: key is its current
// one from now, and the one it had stays accepted beside it until until
// (zero: until the device has switched, or a hand ends it). ErrNotFound
// when there is no such device or it has no key to change.
func (p *PG) RotateTacacsKey(ctx context.Context, name, key string, until time.Time) error {
	return p.deviceWrite(ctx, "device tacacs key rotated", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx, `
			UPDATE devices SET
				tacacs_key_prev = tacacs_key, tacacs_key_prev_until = $3, tacacs_key = halocta_write_text('tacacs:'||name,$2),
				tacacs_key_set_at = now(), tacacs_key_switched_at = NULL, tacacs_key_saved_at = NULL,
				tacacs_key_error = '', tacacs_key_attempts = 0, tacacs_key_tried_at = NULL
			WHERE name = $1 AND tacacs_key <> ''`, name, key, optTime(until)))
	})
}

// ClearTacacsPrevious ends a change of key for a device: the key before
// the current one is no longer accepted. ErrNotFound when there is no
// such change.
func (p *PG) ClearTacacsPrevious(ctx context.Context, name string) error {
	return p.deviceWrite(ctx, "device tacacs key change ended", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx, `
			UPDATE devices SET tacacs_key_prev = '', tacacs_key_prev_until = NULL
			WHERE name = $1 AND tacacs_key_prev <> ''`, name))
	})
}

// TouchTacacsKey dates a device's key from at — for a key set before
// when was kept track of.
func (p *PG) TouchTacacsKey(ctx context.Context, name string, at time.Time) error {
	return p.deviceWrite(ctx, "device tacacs key dated", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx,
			`UPDATE devices SET tacacs_key_set_at = $2 WHERE name = $1 AND tacacs_key <> ''`, name, at))
	})
}

// TacacsKeySeen records that the device sent with its current key: it has
// been given it. The first time is kept.
func (p *PG) TacacsKeySeen(ctx context.Context, name string, at time.Time) error {
	return p.deviceWrite(ctx, "device tacacs key seen in use", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx, `
			UPDATE devices SET tacacs_key_switched_at = COALESCE(tacacs_key_switched_at, $2)
			WHERE name = $1 AND tacacs_key_prev <> ''`, name, at))
	})
}

// TacacsKeyDeployed records that the new key was written into the device
// and saved there. What was found out about it on the way — its platform,
// its SSH host key — is kept with the device.
func (p *PG) TacacsKeyDeployed(ctx context.Context, name string, at time.Time, platform, hostKey string) error {
	return p.deviceWrite(ctx, "device tacacs key written", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx, `
			UPDATE devices SET
				tacacs_key_saved_at = COALESCE(tacacs_key_saved_at, $2),
				tacacs_key_error = '', tacacs_key_tried_at = $2,
				management = management::jsonb || jsonb_build_object(
					'host_key', COALESCE(NULLIF($4, ''), management::jsonb->>'host_key'),
					'platform', COALESCE(NULLIF($3, ''), management::jsonb->>'platform'))
			WHERE name = $1 AND tacacs_key_prev <> ''`, name, at, platform, hostKey))
	})
}

// TacacsKeyDeployFailed records why writing the new key into the device
// did not work, and counts the try.
func (p *PG) TacacsKeyDeployFailed(ctx context.Context, name string, at time.Time, reason string) error {
	return p.deviceWrite(ctx, "device tacacs key not written", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx, `
			UPDATE devices SET tacacs_key_error = $2, tacacs_key_attempts = tacacs_key_attempts + 1, tacacs_key_tried_at = $3
			WHERE name = $1`, name, reason, at))
	})
}

// AcceptHostKey records a device's SSH host key as the one accepted: what
// a login test found, when the administrator says so.
func (p *PG) AcceptHostKey(ctx context.Context, name, hostKey string) error {
	return p.deviceWrite(ctx, "device host key accepted", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx, `
			UPDATE devices SET management = management::jsonb || jsonb_build_object('host_key', $2::text)
			WHERE name = $1`, name, hostKey))
	})
}

// SetDeviceServers records the TACACS+ servers a device has — as the
// platform read them off its configuration, or as an administrator stated
// them — each with whether it is the platform's own. ErrNotFound when
// there is no such device. Only the list is touched: a key being changed
// on the device at the same time is not written over.
func (p *PG) SetDeviceServers(ctx context.Context, name string, servers []model.DeviceServer) error {
	if servers == nil {
		servers = []model.DeviceServer{}
	}
	raw, err := json.Marshal(servers)
	if err != nil {
		return fmt.Errorf("store: device servers: %w", err)
	}
	return p.deviceWrite(ctx, "device servers recorded", name, func(tx pgx.Tx) error {
		return touched(tx.Exec(ctx, `
			UPDATE devices SET management = COALESCE(management, '{}'::jsonb) || jsonb_build_object('servers', $2::jsonb)
			WHERE name = $1`, name, raw))
	})
}

// serversJSON is an identity source's servers as the database keeps them.
func serversJSON(src model.IdentitySource) []byte {
	if src.Servers == nil {
		return []byte("[]")
	}
	raw, err := json.Marshal(src.Servers)
	if err != nil || raw == nil {
		return []byte("[]")
	}
	return raw
}

// MigrateSourceOverrides turns the address an identity source had at each
// site before sources had servers (docs/design-distributed.md, section
// 6.4) into the server it was, and drops the column it was in. It is the
// management node's first act on a database from before: what was stored
// there is read before the column goes. A database that never had the
// column is left alone.
func (p *PG) MigrateSourceOverrides(ctx context.Context) error {
	var exists bool
	if err := p.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		               WHERE table_name = 'identity_sources' AND column_name = 'site_overrides')`).Scan(&exists); err != nil {
		return fmt.Errorf("store: look for site overrides: %w", err)
	}
	if !exists {
		return nil
	}
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: migrate site overrides: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `
		UPDATE identity_sources
		SET servers = servers || COALESCE((
		        SELECT jsonb_agg(jsonb_build_object('name', 'server-' || kv.key, 'url', kv.value->>'url', 'site', kv.key)
		                        ORDER BY kv.key)
		        FROM jsonb_each(site_overrides) kv), '[]'::jsonb)
		WHERE site_overrides <> '{}'::jsonb`); err != nil {
		return fmt.Errorf("store: migrate site overrides: %w", err)
	}
	if _, err := tx.Exec(ctx, `ALTER TABLE identity_sources DROP COLUMN site_overrides`); err != nil {
		return fmt.Errorf("store: drop site overrides: %w", err)
	}
	return tx.Commit(ctx)
}
