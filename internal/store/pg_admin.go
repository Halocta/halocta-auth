package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"halocta/internal/model"
)

// ErrNotFound is returned when a row does not exist; callers map it to 404.
var ErrNotFound = errors.New("store: row not found")

var ErrDeviceParent = errors.New("choose a top-level device without creating nested devices")
var ErrDeviceChanged = errors.New("configuration changed while saving the device; refresh and try again")
var ErrDeviceAddress = errors.New("authentication address is already registered")
var ErrUserExists = errors.New("Local username already exists")

var ErrDeviceExists = errors.New("device name already exists")
var ErrDeviceSite = errors.New("choose an existing device site")
var ErrSiteHasDevices = errors.New("move assigned devices before deleting this site")

func deviceSiteReference(err error) bool {
	var dbErr *pgconn.PgError
	return errors.As(err, &dbErr) && dbErr.Code == "23503" && dbErr.ConstraintName == "devices_site_fkey"
}

var ErrObjectExists = errors.New("This identifier already exists. Open the existing object to edit it or choose another identifier.")
var ErrObjectGone = errors.New("This object was deleted. Refresh the list before continuing.")

type objectIntentKey struct{}

// ObjectWriteContext opts a single management request into create-only or
// update-only semantics. Legacy clients retain the original upsert behavior.
func (p *PG) ObjectWriteContext(ctx context.Context, create bool) context.Context {
	return context.WithValue(ctx, objectIntentKey{}, create)
}

// Table and column are store-owned identifiers. The lock also serializes a
// guarded create against older clients that use unconditional upsert.
func checkObjectWrite(ctx context.Context, tx pgx.Tx, table, column, key string) error {
	create, guarded := ctx.Value(objectIntentKey{}).(bool)
	if !guarded {
		return nil
	}
	target := pgx.Identifier{table}.Sanitize()
	if _, err := tx.Exec(ctx, "LOCK TABLE "+target+" IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return err
	}
	var exists bool
	err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM "+target+" WHERE "+pgx.Identifier{column}.Sanitize()+"=$1)", key).Scan(&exists)
	if err != nil {
		return err
	}
	if create && exists {
		return ErrObjectExists
	}
	if !create && !exists {
		return ErrObjectGone
	}
	return nil
}

func (p *PG) execObjectWrite(ctx context.Context, table, column, key, query string, args ...any) (pgconn.CommandTag, error) {
	if _, guarded := ctx.Value(objectIntentKey{}).(bool); !guarded {
		return p.pool.Exec(ctx, query, args...)
	}
	var tag pgconn.CommandTag
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, table, column, key); err != nil {
			return err
		}
		var err error
		tag, err = tx.Exec(ctx, query, args...)
		return err
	})
	return tag, err
}

// ErrReadOnly guards built-in rows: they ship with the binary and are
// shown as reference templates, so neither the API nor an admin edit may
// change or remove them.
var ErrReadOnly = errors.New("store: built-in row is read-only")

// Management-plane record types, shared with the adminapi package through
// type aliases (adminapi imports this package; the reverse would cycle).

// AdminAccount is one management-plane login.
type AdminAccount struct {
	Username string
	Hash     string
	Role     string
	// Source: "local" rows carry the argon2 hash and authenticate
	// locally (the break-in path); "external" rows are projections of
	// directory logins — the password lives in the identity source and
	// the row refreshes at each successful login.
	Source string
}

// Session is a bearer session; only TokenHash is persisted, never the token.
type Session struct {
	TokenHash []byte
	Username  string
	ExpiresAt time.Time
}

// AuditEntry records one management action.
type AuditEntry struct {
	Username string
	Action   string
	Detail   map[string]any
}

// withWrite runs fn and a config_versions bump in one transaction, so every
// management write both lands atomically and wakes the version poll of the
// authentication daemons (docs/design.md section 6.3).
// configWriteLock is the advisory-lock key every configuration writer
// takes; arbitrary, but fixed for the life of the schema.
const configWriteLock = 1380014401 // shared with the schema and policy setup scripts

func (p *PG) withWrite(ctx context.Context, changelog string, fn func(pgx.Tx) error) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // no-op after commit

	// Configuration writers take turns: the next version number is
	// MAX + 1, so two writers in flight at once would pick the same number
	// and one would fail on the primary key. The lock lives in PostgreSQL
	// (so it also orders the nodes of a cluster) and is released when the
	// transaction ends.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, configWriteLock); err != nil {
		return fmt.Errorf("store: lock configuration: %w", err)
	}
	if err := fn(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO config_versions (version, changelog)
		 SELECT COALESCE(MAX(version), 0) + 1, $1 FROM config_versions`, changelog); err != nil {
		return fmt.Errorf("store: bump version: %w", err)
	}
	return tx.Commit(ctx)
}

// UpsertUser inserts or updates one user.
func (p *PG) UpsertUser(ctx context.Context, u model.User) error {
	return p.writeUser(ctx, u, false)
}

func (p *PG) CreateUser(ctx context.Context, u model.User) error {
	return p.writeUser(ctx, u, true)
}

func (p *PG) writeUser(ctx context.Context, u model.User, createOnly bool) error {
	if u.Groups == nil {
		u.Groups = []string{}
	}
	conflict := `ON CONFLICT (username) DO UPDATE SET
		full_name=excluded.full_name, groups=excluded.groups, password_hash=excluded.password_hash,
		nt_hash=excluded.nt_hash, mfa_secret=excluded.mfa_secret, disabled=excluded.disabled,
		tz=excluded.tz, email=excluded.email, updated_at=now()`
	if createOnly {
		conflict = "ON CONFLICT (username) DO NOTHING"
	}
	return p.withWrite(ctx, "user write: "+u.Username, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO users (username,full_name,groups,password_hash,nt_hash,mfa_secret,disabled,tz,email,expires_at,updated_at)
 VALUES ($1,$2,$3,$4,halocta_write_text('nt:'||$1,$5),halocta_write_text('local-factor:'||$1,$6),$7,$8,$9,$10,now()) `+conflict, u.Username, u.FullName, u.Groups, u.Hash, u.NTHash, u.MFASecret, u.Disabled, u.TZ, u.Email, u.ExpiresAt)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrUserExists
		}
		return err
	})
}

// RehashUserPassword swaps a user's password hash only if it still holds
// the one that was just verified (compare-and-swap): a concurrent admin
// password change must not be overwritten by the background migration.
// It deliberately does not bump the config version — a re-derived hash
// verifies identically, so the engine snapshot need not reload.
func (p *PG) RehashUserPassword(ctx context.Context, username, oldHash, newHash string) error {
	return p.withWrite(ctx, "user rehash: "+username, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx,
			`UPDATE users SET password_hash = $3, updated_at = now()
			 WHERE username = $1 AND password_hash = $2`,
			username, oldHash, newHash)
		if err != nil {
			return fmt.Errorf("store: rehash user: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeleteUser removes one user; missing names give ErrNotFound.
func (p *PG) DeleteUser(ctx context.Context, username string) error {
	return p.withWrite(ctx, "user delete: "+username, func(tx pgx.Tx) error {
		if err := checkSponsorDeletion(ctx, tx, username, false); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM users WHERE username = $1`, username)
		if err != nil {
			return fmt.Errorf("store: delete user: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// Configuration writers hold configWriteLock, including import and delete.
// whole is the device being saved with all of its addresses at once, and ""
// for any other write: its own entries were told apart before they came,
// and do not stand in one another's way here.
func prepareDeviceAddress(ctx context.Context, tx pgx.Tx, d *model.Device, whole string) error {
	var hasChildren bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM devices WHERE parent_device=$1)", d.Name).Scan(&hasChildren); err != nil {
		return err
	}
	if d.ParentDevice != "" {
		if hasChildren || d.ParentDevice == d.Name {
			return ErrDeviceParent
		}
		err := tx.QueryRow(ctx, "SELECT COALESCE(site,''),vendor FROM devices WHERE name=$1 AND parent_device IS NULL", d.ParentDevice).Scan(&d.Site, &d.Vendor)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrDeviceParent
		}
		if err != nil {
			return err
		}
	}
	// Existing standalone clients may share historical ranges. Once one side
	// belongs to a multi-address device its exact address must be unambiguous.
	var duplicate bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT FROM devices other WHERE other.name <> $1
		  AND ($4 = '' OR (other.name <> $4 AND other.parent_device IS DISTINCT FROM $4))
		  AND ($3 OR other.auth_protocols IS NOT NULL OR other.parent_device IS NOT NULL OR EXISTS (
		    SELECT FROM devices child WHERE child.parent_device = other.name))
		  AND network(other.ip::inet) = network($2::inet))`, d.Name, d.IP, hasChildren || d.ParentDevice != "" || d.AuthProtocols != nil, whole).Scan(&duplicate)
	if err != nil {
		return err
	}
	if duplicate {
		return ErrDeviceAddress
	}
	return nil
}

// CreateDevice never replaces a row, even when two requests race to create it.
func (p *PG) CreateDevice(ctx context.Context, d model.Device) error {
	return p.withWrite(ctx, "device create: "+d.Name, func(tx pgx.Tx) error {
		if err := permitDevices(ctx, tx, []model.Device{d}); err != nil {
			return err
		}
		if err := prepareDeviceAddress(ctx, tx, &d, ""); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, insertDeviceSQL+" ON CONFLICT (name) DO NOTHING", deviceValues(d)...)
		if deviceSiteReference(err) {
			return ErrDeviceSite
		}
		if err != nil {
			return fmt.Errorf("store: create device: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrDeviceExists
		}
		return nil
	})
}

// UpsertDevice inserts or updates one device.
func (p *PG) UpsertDevice(ctx context.Context, d model.Device) error {
	return p.writeDevice(ctx, d, nil)
}

// UpdateDeviceAtVersion keeps a concurrent key rotation or deletion from being
// overwritten by an editor merging write-only credentials into the record.
func (p *PG) UpdateDeviceAtVersion(ctx context.Context, d model.Device, expected int64) error {
	return p.writeDevice(ctx, d, &expected)
}

func (p *PG) writeDevice(ctx context.Context, d model.Device, expected *int64) error {
	return p.withWrite(ctx, "device upsert: "+d.Name, func(tx pgx.Tx) error {
		if err := permitDevices(ctx, tx, []model.Device{d}); err != nil {
			return err
		}
		if expected != nil {
			var current int64
			if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(version),0) FROM config_versions").Scan(&current); err != nil {
				return err
			}
			if current != *expected {
				return ErrDeviceChanged
			}
		}
		if err := prepareDeviceAddress(ctx, tx, &d, ""); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, insertDeviceSQL+" ON CONFLICT (name) DO UPDATE SET "+deviceUpdates,
			deviceValues(d)...); err != nil {
			if deviceSiteReference(err) {
				return ErrDeviceSite
			}
			return fmt.Errorf("store: upsert device: %w", err)
		}
		_, err := tx.Exec(ctx, "UPDATE devices SET site=NULLIF($2,''),vendor=$3 WHERE parent_device=$1 AND (site IS DISTINCT FROM NULLIF($2,'') OR vendor<>$3)", d.Name, d.Site, d.Vendor)
		if err != nil {
			return err
		}
		return checkSavedGateways(ctx, tx)
	})
}

// SaveDevice writes a device with every one of its authentication
// addresses as one thing: entries is the device's own entry first and its
// other addresses after, each whole. An entry of the device that is not
// among them is removed. moved names the entry whose address now stands in
// the device's own, where there is one: the policies that cited it by name
// cite the device instead, its requests being the device's now. Nothing is
// written unless all of it can be. expected is the configuration version
// the entries were read at; nil makes a device that must not stand yet.
func (p *PG) SaveDevice(ctx context.Context, entries []model.Device, moved string, expected *int64) error {
	device := entries[0]
	return p.withWrite(ctx, "device save: "+device.Name, func(tx pgx.Tx) error {
		if err := permitDevices(ctx, tx, entries); err != nil {
			return err
		}
		if expected != nil {
			var current int64
			if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(version),0) FROM config_versions").Scan(&current); err != nil {
				return err
			}
			if current != *expected {
				return ErrDeviceChanged
			}
		}
		standing, err := deviceEntries(ctx, tx, device.Name)
		if err != nil {
			return err
		}
		if expected == nil && standing[device.Name] {
			return ErrDeviceExists
		}
		kept := make(map[string]bool, len(entries))
		for i, e := range entries {
			// The service tells addresses apart by the source address
			// alone: one of the device's is not two of them, whatever
			// their descriptions say.
			for _, other := range entries[:i] {
				if sameAddress(e.IP, other.IP) {
					return ErrDeviceAddress
				}
			}
			if kept[e.Name] {
				return ErrDeviceAddress
			}
			kept[e.Name] = true
		}
		// Access points registered with one of its addresses are the
		// device's: it is one device.
		if len(standing) > 0 {
			if err := controllerToDevice(ctx, tx, standing, device.Name); err != nil {
				return err
			}
		}
		// What is gone goes first, so an address may move to another entry.
		for _, name := range slices.Sorted(maps.Keys(standing)) {
			if kept[name] {
				continue
			}
			if err := checkAPReference(ctx, tx, "controller", name); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE name = $1`, name); err != nil {
				return fmt.Errorf("store: remove address %s: %w", name, err)
			}
		}
		// The device's own entry first: an address takes its site and
		// vendor from it.
		for i := range entries {
			d := entries[i]
			if err := prepareDeviceAddress(ctx, tx, &d, device.Name); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, insertDeviceSQL+" ON CONFLICT (name) DO UPDATE SET "+deviceUpdates,
				deviceValues(d)...); err != nil {
				if deviceSiteReference(err) {
					return ErrDeviceSite
				}
				return fmt.Errorf("store: save device: %w", err)
			}
		}
		if moved != "" {
			if err := renameInPolicies(ctx, tx, moved, device.Name); err != nil {
				return err
			}
		}
		return checkSavedGateways(ctx, tx)
	})
}

// controllerToDevice has the access points registered with one of a
// device's addresses registered with the device.
func controllerToDevice(ctx context.Context, tx pgx.Tx, entries map[string]bool, device string) error {
	aps, err := readAccessPoints(ctx, tx)
	if err != nil {
		return err
	}
	changed := false
	for i := range aps {
		if entries[aps[i].Controller] && aps[i].Controller != device {
			aps[i].Controller, changed = device, true
		}
	}
	if !changed {
		return nil
	}
	return saveAccessPoints(ctx, tx, aps)
}

// sameAddress says whether two entries are one address as the
// authentication service sees it: the address itself, or the network of a
// range — 192.0.2.1 and 192.0.2.1/32 being one.
func sameAddress(a, b string) bool {
	return addressNetwork(a) == addressNetwork(b) && addressNetwork(a).IsValid()
}

func addressNetwork(ip string) netip.Prefix {
	if addr, err := netip.ParseAddr(ip); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()).Masked()
	}
	prefix, _ := netip.ParsePrefix(ip)
	return prefix.Masked()
}

// deviceEntries names the entries that stand for a device: its own, and
// those of its other addresses.
func deviceEntries(ctx context.Context, tx pgx.Tx, device string) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT name FROM devices WHERE name = $1 OR parent_device = $1 FOR UPDATE`, device)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		names[name] = true
	}
	return names, rows.Err()
}

// renameInPolicies has the policies that cite an entry by name cite another
// where it went: an address that moved from one entry into another is
// served under the other's name, and the requests a policy names are the
// same.
func renameInPolicies(ctx context.Context, tx pgx.Tx, from, to string) error {
	rows, err := tx.Query(ctx, `SELECT name, match FROM policies`)
	if err != nil {
		return err
	}
	defer rows.Close()
	type rewritten struct {
		name  string
		match []byte
	}
	var changes []rewritten
	for rows.Next() {
		var name string
		var raw []byte
		if err := rows.Scan(&name, &raw); err != nil {
			return err
		}
		// Numbers stay as written: only the device names are touched.
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var match map[string]any
		if err := dec.Decode(&match); err != nil {
			return fmt.Errorf("store: policy %s match: %w", name, err)
		}
		if !renameInMatch(match, from, to) {
			continue
		}
		match2, err := json.Marshal(match)
		if err != nil {
			return fmt.Errorf("store: policy %s match: %w", name, err)
		}
		changes = append(changes, rewritten{name, match2})
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, c := range changes {
		if _, err := tx.Exec(ctx, `UPDATE policies SET match = $2 WHERE name = $1`, c.name, c.match); err != nil {
			return fmt.Errorf("store: policy %s: %w", c.name, err)
		}
	}
	return nil
}

// renameInMatch replaces from with to where a policy's match names devices
// — as policies were stored before, as numbered rules, and as a TACACS+
// scope — and says whether anything changed.
func renameInMatch(match map[string]any, from, to string) bool {
	changed := false
	for _, field := range []string{"devices", "tacacs_devices"} {
		if values, ok := match[field].([]any); ok {
			match[field] = renameInValues(values, from, to, &changed)
		}
	}
	if rules, ok := match["rules"].([]any); ok {
		for _, rule := range rules {
			r, ok := rule.(map[string]any)
			if !ok || r["field"] != "devices" {
				continue
			}
			if values, ok := r["values"].([]any); ok {
				r["values"] = renameInValues(values, from, to, &changed)
			}
		}
	}
	return changed
}

// renameInValues is values with from in the place of to, named once.
func renameInValues(values []any, from, to string, changed *bool) []any {
	out := make([]any, 0, len(values))
	seen := false
	for _, v := range values {
		if name, ok := v.(string); ok {
			if name == from {
				v, name, *changed = to, to, true
			}
			if name == to {
				if seen {
					*changed = true
					continue
				}
				seen = true
			}
		}
		out = append(out, v)
	}
	return out
}

// DeleteDevice removes a device — with every one of its authentication
// addresses — or, named by one of them, that address alone.
func (p *PG) DeleteDevice(ctx context.Context, name string) error {
	return p.withWrite(ctx, "device delete: "+name, func(tx pgx.Tx) error {
		var entry bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM devices WHERE name = $1 OR parent_device = $1)`, name).Scan(&entry); err != nil {
			return err
		}
		if !entry {
			return ErrNotFound
		}
		var addresses int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE parent_device = $1`, name).Scan(&addresses); err != nil {
			return err
		}
		names := []string{name}
		if addresses > 0 {
			rows, err := tx.Query(ctx, `SELECT name FROM devices WHERE parent_device = $1 ORDER BY name`, name)
			if err != nil {
				return err
			}
			for rows.Next() {
				var address string
				if err := rows.Scan(&address); err != nil {
					rows.Close()
					return err
				}
				names = append(names, address)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
		}
		for _, each := range names {
			if err := checkAPReference(ctx, tx, "controller", each); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE name = $1 OR parent_device = $1`, name); err != nil {
			return fmt.Errorf("store: delete device: %w", err)
		}
		return checkSavedGateways(ctx, tx)
	})
}

// UpsertPolicy inserts or updates one policy.
func (p *PG) UpsertPolicy(ctx context.Context, pol model.Policy) error {
	return p.withWrite(ctx, "policy upsert: "+pol.Name, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "policies", "name", pol.Name); err != nil {
			return err
		}
		if err := saveEndpointPolicyGroups(ctx, tx, nil, []model.Policy{pol}); err != nil {
			return err
		}
		match, err := json.Marshal(pol.Match)
		if err != nil {
			return fmt.Errorf("store: policy match: %w", err)
		}
		outputs, err := json.Marshal(pol.Outputs)
		if err != nil {
			return fmt.Errorf("store: policy outputs: %w", err)
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO policies (name, priority, enabled, match, allow, outputs)
			VALUES ($1, $2, $3, $4, $5, $6)
			ON CONFLICT (name) DO UPDATE SET
				priority = EXCLUDED.priority, enabled = EXCLUDED.enabled,
				match = EXCLUDED.match, allow = EXCLUDED.allow, outputs = EXCLUDED.outputs`,
			pol.Name, pol.Priority, pol.Enabled, match, pol.Allow, outputs)
		if err != nil {
			return fmt.Errorf("store: upsert policy: %w", err)
		}
		return nil
	})
}

// A proposed order includes the priority the operator saw for each policy.
type OrderedPolicy struct {
	Name     string `json:"name"`
	Priority int    `json:"priority"`
}

var ErrPolicyOrderChanged = errors.New("policy list changed; reload before reordering")

func (p *PG) ReorderPolicies(ctx context.Context, order []OrderedPolicy) error {
	return p.withWrite(ctx, "policy order updated", func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, "SELECT name, priority FROM policies")
		if err != nil {
			return err
		}
		current, err := pgx.CollectRows(rows, pgx.RowToStructByPos[OrderedPolicy])
		if err != nil {
			return err
		}
		if len(current) != len(order) {
			return ErrPolicyOrderChanged
		}
		priorities := make(map[string]int, len(current))
		for _, item := range current {
			priorities[item.Name] = item.Priority
		}
		names := make([]string, 0, len(order))
		for _, item := range order {
			priority, ok := priorities[item.Name]
			if !ok || priority != item.Priority {
				return ErrPolicyOrderChanged
			}
			delete(priorities, item.Name)
			names = append(names, item.Name)
		}
		_, err = tx.Exec(ctx, `UPDATE policies p SET priority = idx * 10
			FROM unnest($1::text[]) WITH ORDINALITY AS proposed(name, idx)
			WHERE p.name = proposed.name AND p.priority <> idx * 10`, names)
		return err
	})
}

// DeletePolicy removes one policy.
func (p *PG) DeletePolicy(ctx context.Context, name string) error {
	return p.withWrite(ctx, "policy delete: "+name, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM policies WHERE name = $1`, name)
		if err != nil {
			return fmt.Errorf("store: delete policy: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// EnsureInitialAdmin is only used by the legacy environment bootstrap. Once
// another administrator exists, removing the original account is permanent.
func (p *PG) EnsureInitialAdmin(ctx context.Context, username, hash string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE admin_accounts IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO admin_accounts (username,password_hash,role)
			SELECT $1::text,$2::text,'admin' WHERE NOT EXISTS (SELECT FROM admin_accounts)`, username, hash)
		return err
	})
}

// EnsureAdmin creates a management account if the name does not exist yet
// (bootstrap); it never overwrites an existing password.
func (p *PG) EnsureAdmin(ctx context.Context, username, hash, role string) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO admin_accounts (username, password_hash, role)
		VALUES ($1, $2, $3)
		ON CONFLICT (username) DO NOTHING`, username, hash, role)
	if err != nil {
		return fmt.Errorf("store: ensure admin: %w", err)
	}
	return nil
}

// LookupAdmin fetches one management account.
func (p *PG) LookupAdmin(ctx context.Context, username string) (AdminAccount, error) {
	var a AdminAccount
	err := p.pool.QueryRow(ctx,
		`SELECT username, password_hash, role, source FROM admin_accounts WHERE username = $1`, username).
		Scan(&a.Username, &a.Hash, &a.Role, &a.Source)
	if errors.Is(err, pgx.ErrNoRows) {
		return a, ErrNotFound
	}
	if err != nil {
		return a, fmt.Errorf("store: lookup admin: %w", err)
	}
	return a, nil
}

// CreateSession stores one hashed bearer session.
func (p *PG) CreateSession(ctx context.Context, s Session) error {
	_, err := p.pool.Exec(ctx, `
		INSERT INTO admin_sessions (token_hash, username, expires_at)
		VALUES ($1, $2, $3)`, s.TokenHash, s.Username, s.ExpiresAt)
	if err != nil {
		return fmt.Errorf("store: create session: %w", err)
	}
	return nil
}

// CreateVerifiedSession serializes local password verification with resets.
func (p *PG) CreateVerifiedSession(ctx context.Context, s Session, verifiedHash string) error {
	tag, err := p.pool.Exec(ctx, `WITH verified AS (
        SELECT username FROM admin_accounts WHERE username=$2 AND password_hash=$4 AND source<>'external' FOR SHARE
    ) INSERT INTO admin_sessions(token_hash,username,expires_at) SELECT $1,username,$3 FROM verified`,
		s.TokenHash, s.Username, s.ExpiresAt, verifiedHash)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// LookupSession resolves a hashed token to its session.
func (p *PG) LookupSession(ctx context.Context, tokenHash []byte) (Session, error) {
	var s Session
	err := p.pool.QueryRow(ctx,
		`SELECT token_hash, username, expires_at FROM admin_sessions WHERE token_hash = $1`, tokenHash).
		Scan(&s.TokenHash, &s.Username, &s.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, ErrNotFound
	}
	if err != nil {
		return s, fmt.Errorf("store: lookup session: %w", err)
	}
	return s, nil
}

// DeleteSession drops one session (logout).
func (p *PG) DeleteSession(ctx context.Context, tokenHash []byte) error {
	if _, err := p.pool.Exec(ctx,
		`DELETE FROM admin_sessions WHERE token_hash = $1`, tokenHash); err != nil {
		return fmt.Errorf("store: delete session: %w", err)
	}
	return nil
}

// SiteNone is the Site filter that selects the events of no site: those of
// an engine that writes to the database directly. No site can be named "-"
// (a name starts with a letter or a digit).
const SiteNone = "-"

// AcctFilter narrows the accounting lookups; zero fields match everything.
type AcctFilter struct {
	Username string
	NASIP    string
	Event    string // command | session-start | session-end (see model.AcctEvent.Event)
	Q        string // lower-cased substring on username, command and addresses
	From     time.Time
	Site     string // a site's name, SiteNone, or "" for every site
	Limit    int
}

// LookupAcct returns the newest TACACS+ accounting records.
func (p *PG) LookupAcct(ctx context.Context, f AcctFilter) ([]model.AcctEvent, error) {
	rows, err := p.pool.Query(ctx, `
		WITH fortigate AS (
			SELECT acct_tacacs.*,
				CASE WHEN args @> ARRAY['service=fortigate'] THEN (
					SELECT NULLIF(regexp_replace(substr(arg, 8), '^"(.*)"$', '\1'), '')
					FROM unnest(args) arg WHERE arg LIKE 'reason=%' LIMIT 1
				) END AS reason
			FROM acct_tacacs
		), accounting AS (
			SELECT ts, node_id, protocol, nas_ip, session_id, kind, username, port, rem_addr, args, site,
				CASE WHEN 'event=cmd_acct'=ANY(args) THEN COALESCE(reason, cmd) ELSE cmd END AS cmd,
				CASE WHEN 'event=sys_acct'=ANY(args) THEN COALESCE(reason, '') ELSE '' END AS detail
			FROM fortigate
		), classified AS (
			SELECT accounting.*, CASE
				WHEN detail ~* '^(add|edit|delete|move|rename|clone|purge) ' THEN 'config-change'
				WHEN cmd <> '' THEN 'command'
				WHEN kind = 'stop' THEN 'session-end'
				ELSE 'session-start'
			END AS event_type
			FROM accounting
		)
		SELECT ts, node_id, protocol, nas_ip, session_id, kind, username, port, rem_addr, cmd, args, site, detail, event_type
		FROM classified
		WHERE ($1 = '' OR username = $1)
			AND ($2 = '' OR nas_ip = $2)
			AND ($3 = '' OR $3 = event_type)
			AND ($4 = '' OR position($4 in lower(concat_ws(' ', username, nas_ip, rem_addr, cmd, detail))) > 0)
			AND ($5 = '0001-01-01 00:00:00Z'::timestamptz OR ts >= $5)
			AND ($7 = '' OR site = $7 OR ($7 = '-' AND site = ''))
            AND ($8::text[] IS NULL OR (site<>'' AND site=ANY($8)))
		ORDER BY ts DESC LIMIT $6`, f.Username, f.NASIP, f.Event, f.Q, f.From, f.Limit, f.Site, managementSites(ctx))
	if err != nil {
		return nil, fmt.Errorf("store: lookup acct: %w", err)
	}
	defer rows.Close()
	var out []model.AcctEvent
	for rows.Next() {
		var ev model.AcctEvent
		var session int64
		if err := rows.Scan(&ev.Time, &ev.Node, &ev.Protocol, &ev.NAS, &session, &ev.Kind,
			&ev.Username, &ev.Port, &ev.RemAddr, &ev.Cmd, &ev.Args, &ev.Site, &ev.Detail, &ev.EventType); err != nil {
			return nil, fmt.Errorf("store: acct row: %w", err)
		}
		ev.Session = uint32(session)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// WriteAudit records one management action.
func (p *PG) WriteAudit(ctx context.Context, e AuditEntry) error {
	detail, err := json.Marshal(e.Detail)
	if err != nil {
		detail = []byte("{}")
	}
	if _, err := p.pool.Exec(ctx,
		`INSERT INTO admin_audit (username, action, detail) VALUES ($1, $2, $3)`,
		e.Username, e.Action, detail); err != nil {
		return fmt.Errorf("store: write audit: %w", err)
	}
	return nil
}

// ConfigVersion returns the current configuration version.
func (p *PG) ConfigVersion(ctx context.Context) (int64, error) {
	var version int64
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM config_versions`).Scan(&version)
	if err != nil {
		return 0, fmt.Errorf("store: config version: %w", err)
	}
	return version, nil
}

// ConfigChange is one configuration version. Every save is one, and is
// applied the moment it is written.
type ConfigChange struct {
	Version   int64
	At        time.Time
	Changelog string
}

// LastConfigChange returns the newest configuration version; ErrNotFound
// when nothing has been saved yet.
func (p *PG) LastConfigChange(ctx context.Context) (ConfigChange, error) {
	var c ConfigChange
	err := p.pool.QueryRow(ctx,
		`SELECT version, applied_at, changelog FROM config_versions ORDER BY version DESC LIMIT 1`).
		Scan(&c.Version, &c.At, &c.Changelog)
	if errors.Is(err, pgx.ErrNoRows) {
		return ConfigChange{}, ErrNotFound
	}
	if err != nil {
		return ConfigChange{}, fmt.Errorf("store: last config change: %w", err)
	}
	return c, nil
}

var ErrGroupMapChanged = errors.New("directory group mappings changed")

// UpsertIdentitySource inserts or updates one directory source.
func (p *PG) UpsertIdentitySource(ctx context.Context, src model.IdentitySource) error {
	return p.SaveIdentitySource(ctx, src, nil)
}

// SaveIdentitySource compares the catalog version under the configuration
// writer lock, including for security settings changed in another session.
func (p *PG) SaveIdentitySource(ctx context.Context, src model.IdentitySource, expectedVersion *int64) error {
	if err := src.ValidateDirectoryTransport(); err != nil {
		return err
	}
	src = src.WithLegacyTransport()
	if src.DefaultGroups == nil {
		src.DefaultGroups = []string{} // NOT NULL text[] column rejects NULL
	}
	groupMap, err := json.Marshal(src.GroupMap)
	if err != nil {
		return fmt.Errorf("store: group map: %w", err)
	}
	if groupMap == nil {
		groupMap = []byte("{}")
	}
	var expected any
	if src.ExpectedGroupMap != nil {
		expected = src.ExpectedGroupMap
	}
	servers := serversJSON(src)
	return p.withWrite(ctx, "identity source upsert: "+src.Name, func(tx pgx.Tx) error {
		if expectedVersion != nil {
			if err := checkIdentityVersion(ctx, tx, *expectedVersion); err != nil {
				return err
			}
		}
		if err := checkObjectWrite(ctx, tx, "identity_sources", "name", src.Name); err != nil {
			return err
		}
		if err := checkSponsorSource(ctx, tx, src); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO identity_sources (name, type, url, bind_dn, bind_password, base_dn, user_filter, group_map, default_groups, start_tls, ca_cert, servers, allow_insecure_bind)
			VALUES ($1, $2, $3, $4, halocta_write_text('ldap:'||$1,$5), $6, $7, $8, $9, $10, $11, $12::jsonb, $13)
			ON CONFLICT (name) DO UPDATE SET
				type = EXCLUDED.type, url = EXCLUDED.url, bind_dn = EXCLUDED.bind_dn,
				bind_password = EXCLUDED.bind_password, base_dn = EXCLUDED.base_dn,
				user_filter = EXCLUDED.user_filter, group_map = EXCLUDED.group_map,
				default_groups = EXCLUDED.default_groups, start_tls = EXCLUDED.start_tls,
				ca_cert = EXCLUDED.ca_cert, servers = EXCLUDED.servers, allow_insecure_bind = EXCLUDED.allow_insecure_bind
			WHERE $14::jsonb IS NULL OR COALESCE(NULLIF(identity_sources.group_map,'null'::jsonb),'{}'::jsonb)=$14`,
			src.Name, src.Type, src.URL, src.BindDN, src.BindPassword, src.BaseDN,
			src.UserFilter, groupMap, src.DefaultGroups, src.StartTLS, src.CACert, servers, src.AllowInsecureBind, expected)
		if err != nil {
			return fmt.Errorf("store: upsert identity source: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrGroupMapChanged
		}
		return nil
	})
}

// DeleteIdentitySource removes one directory source.
func (p *PG) DeleteIdentitySource(ctx context.Context, name string) error {
	return p.withWrite(ctx, "identity source delete: "+name, func(tx pgx.Tx) error {
		var referenced bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM identity_sequences WHERE $1 = ANY(sources))
			OR EXISTS(SELECT FROM sites WHERE (settings #> '{identity,chain}') ? $1)`, name).Scan(&referenced); err != nil {
			return err
		}
		if referenced {
			return ErrSourceReferenced
		}
		if err := checkSponsorSource(ctx, tx, model.IdentitySource{Name: name}); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM identity_sources WHERE name = $1`, name)
		if err != nil {
			return fmt.Errorf("store: delete identity source: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// LookupAcctRadius returns the newest RADIUS accounting events.
func (p *PG) LookupAcctRadius(ctx context.Context, f AcctFilter) ([]model.RadiusAcctEvent, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT ts, node_id, nas_ip, nas_identifier, username, session_id,
		       status, framed_ip, session_time, input_octets, output_octets, site, to_jsonb(acct_radius)->'endpoint_info'
		FROM acct_radius
		WHERE ($1 = '' OR username = $1)
			AND ($2 = '' OR nas_ip = $2)
			AND ($3 = ''
				OR ($3 = 'session-start' AND status <> 'stop')
				OR ($3 = 'session-end'   AND status = 'stop'))
			AND ($4 = '' OR position($4 in lower(username || ' ' || nas_ip || ' ' || nas_identifier || ' ' || framed_ip)) > 0)
			AND ($5 = '0001-01-01 00:00:00Z'::timestamptz OR ts >= $5)
			AND ($7 = '' OR site = $7 OR ($7 = '-' AND site = ''))
            AND ($8::text[] IS NULL OR (site<>'' AND site=ANY($8)))
		ORDER BY ts DESC LIMIT $6`, f.Username, f.NASIP, f.Event, f.Q, f.From, f.Limit, f.Site, managementSites(ctx))
	if err != nil {
		return nil, fmt.Errorf("store: lookup radius acct: %w", err)
	}
	defer rows.Close()
	var out []model.RadiusAcctEvent
	for rows.Next() {
		var e model.RadiusAcctEvent
		if err := rows.Scan(&e.Time, &e.Node, &e.NASIP, &e.NASIdentifier, &e.Username,
			&e.SessionID, &e.Status, &e.FramedIP, &e.SessionTime,
			&e.InputOctets, &e.OutputOctets, &e.Site, &e.Endpoint); err != nil {
			return nil, fmt.Errorf("store: radius acct row: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// AuditEntryRow is one management audit record for display.
type AuditEntryRow struct {
	Time     string `json:"time"`
	Username string `json:"username"`
	Action   string `json:"action"`
	Detail   string `json:"detail"`
}

// LookupAudit returns the newest management audit rows.
func (p *PG) LookupAudit(ctx context.Context, limit int) ([]AuditEntryRow, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT ts, username, action, COALESCE(detail::text, '{}')
		FROM admin_audit ORDER BY ts DESC LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: lookup audit: %w", err)
	}
	defer rows.Close()
	var out []AuditEntryRow
	for rows.Next() {
		var e AuditEntryRow
		var ts time.Time
		if err := rows.Scan(&ts, &e.Username, &e.Action, &e.Detail); err != nil {
			return nil, fmt.Errorf("store: audit row: %w", err)
		}
		e.Time = ts.UTC().Format(time.RFC3339)
		out = append(out, e)
	}
	return out, rows.Err()
}

// ActivityPoint is one hour bucket of authentication traffic.
type ActivityPoint struct {
	SSO    int    `json:"sso"`
	Hour   string `json:"hour"`
	Tacacs int    `json:"tacacs"`
	Radius int    `json:"radius"`
}

// Stats is the dashboard summary.
type Stats struct {
	Users          int `json:"users"`
	Devices        int `json:"devices"`
	Policies       int `json:"policies"`
	EventsToday    int `json:"events_today"`
	ActiveUsers24h int `json:"active_users_24h"`
	// Authn24h/Failures24h/SuccessRate24h describe authentication
	// outcomes (authn_logs) rather than accounting volume, backing the
	// dashboard success-rate and failure metric cards.
	Authn24h         int                `json:"authn_24h"`
	Failures24h      int                `json:"failures_24h"`
	SuccessRate24h   float64            `json:"success_rate_24h"` // 0..1
	Activity24h      []ActivityPoint    `json:"activity_24h"`
	FailureBreakdown []FailureBreakdown `json:"failure_breakdown"`
}

// LoadStats reads inventory, accounting activity and authentication outcomes.
func (p *PG) LoadStats(ctx context.Context) (Stats, error) {
	var s Stats
	if err := p.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM users WHERE NOT disabled),
		(SELECT count(*) FROM devices WHERE parent_device IS NULL),
		(SELECT count(*) FROM policies WHERE enabled)`).
		Scan(&s.Users, &s.Devices, &s.Policies); err != nil {
		return s, fmt.Errorf("store: stats counts: %w", err)
	}
	if err := p.pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM (
			SELECT ts FROM acct_tacacs WHERE ts > now() - interval '24 hours'
			UNION ALL SELECT ts FROM acct_radius WHERE ts > now() - interval '24 hours') t),
		(SELECT count(DISTINCT username) FROM (
			SELECT username, ts FROM acct_tacacs WHERE ts > now() - interval '24 hours'
			UNION ALL SELECT username, ts FROM acct_radius WHERE ts > now() - interval '24 hours') u)`).
		Scan(&s.EventsToday, &s.ActiveUsers24h); err != nil {
		return s, fmt.Errorf("store: stats 24h: %w", err)
	}
	// One read supplies both the cards and the chart. Anchor the 24 one-hour
	// buckets to the start of the rolling window, including its partial clock hours.
	rows, err := p.pool.Query(ctx, `WITH bounds AS (SELECT now()-interval '24 hours' AS start_at, now() AS end_at),
		events AS (
            SELECT ts,protocol,result FROM authn_logs, bounds
            WHERE ts>=start_at AND ts<end_at AND username<>$1 AND protocol IN ('radius','tacacs')
            UNION ALL
            SELECT at,'sso',result FROM sso_runtime_audit,bounds
            WHERE at>=start_at AND at<end_at AND username<>$1 AND `+ssoApplicationEventSQL+`
        ), counts AS (
            SELECT floor(extract(epoch FROM (ts-start_at))/3600)::int AS bucket,
                count(*) FILTER (WHERE protocol='radius') AS radius,
                count(*) FILTER (WHERE protocol='tacacs') AS tacacs,
                count(*) FILTER (WHERE protocol='sso') AS sso,
                count(*) FILTER (WHERE result <> 'success') AS failures
            FROM events,bounds GROUP BY 1)
        SELECT start_at + n * interval '1 hour', coalesce(radius,0),coalesce(tacacs,0),coalesce(sso,0),coalesce(failures,0)
        FROM bounds CROSS JOIN generate_series(0,23) AS n LEFT JOIN counts ON bucket=n ORDER BY n`, model.ProbeUser)
	if err != nil {
		return s, fmt.Errorf("store: authentication trend: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var point ActivityPoint
		var at time.Time
		var failed int
		if err := rows.Scan(&at, &point.Radius, &point.Tacacs, &point.SSO, &failed); err != nil {
			return s, err
		}
		point.Hour = at.Local().Format("15:04")
		s.Activity24h = append(s.Activity24h, point)
		s.Authn24h += point.Radius + point.Tacacs + point.SSO
		s.Failures24h += failed
	}
	if err := rows.Err(); err != nil {
		return s, err
	}
	if s.Authn24h > 0 {
		s.SuccessRate24h = float64(s.Authn24h-s.Failures24h) / float64(s.Authn24h)
	}

	s.FailureBreakdown, err = p.failureBreakdown(ctx)
	return s, err
}

// UpsertCommandSet inserts or updates one command set.
func (p *PG) UpsertCommandSet(ctx context.Context, cs model.CommandSet) error {
	entries, err := json.Marshal(cs.Entries)
	if err != nil {
		return fmt.Errorf("store: entries: %w", err)
	}
	if entries == nil {
		entries = []byte("[]")
	}
	return p.withWrite(ctx, "command set upsert: "+cs.Name, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "command_sets", "name", cs.Name); err != nil {
			return err
		}
		var builtin bool
		if err := tx.QueryRow(ctx,
			`SELECT builtin FROM command_sets WHERE name = $1`, cs.Name).Scan(&builtin); err != nil {
			if err == pgx.ErrNoRows {
				builtin = false
			} else {
				return fmt.Errorf("store: upsert command set: %w", err)
			}
		}
		if builtin {
			return ErrReadOnly
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO command_sets (name, description, default_action, entries, platform)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET
				description = EXCLUDED.description, default_action = EXCLUDED.default_action,
				entries = EXCLUDED.entries, platform = EXCLUDED.platform`,
			cs.Name, cs.Description, cs.DefaultAction, entries, cs.Platform)
		if err != nil {
			return fmt.Errorf("store: upsert command set: %w", err)
		}
		return nil
	})
}

// BuiltinCommandSets are seeded at startup so a fresh installation has
// usable command sets without building one first. One pair per vendor OS
// Halocta Auth has verified on real hardware, plus a cross-vendor pair that is
// the union of the syntaxes for mixed fleets.
var BuiltinCommandSets = []model.CommandSet{
	{
		Name:          "network-operator",
		Description:   "只读巡检：show/display、ping、traceroute 等查看类命令，默认拒绝其余；跨厂商通用",
		Platform:      "",
		DefaultAction: "deny",
		Entries: []model.CommandRule{
			{Action: "permit", Pattern: `show .*`},
			{Action: "permit", Pattern: `display .*`},
			{Action: "permit", Pattern: `ping .*`},
			{Action: "permit", Pattern: `traceroute .*`},
			{Action: "permit", Pattern: `tracert .*`},
			{Action: "permit", Pattern: `terminal .*`},
			{Action: "permit", Pattern: `screen-length .*`},
			{Action: "permit", Pattern: `exit`},
			{Action: "permit", Pattern: `quit`},
			{Action: "permit", Pattern: `return`},
			{Action: "permit", Pattern: `end`},
		},
		Builtin: true,
	},
	{
		Name:          "network-admin",
		Description:   "网络管理员：配置与保存，拒绝 reload/reboot/erase 等破坏性命令；跨厂商通用",
		Platform:      "",
		DefaultAction: "deny",
		Entries: []model.CommandRule{
			{Action: "permit", Pattern: `show .*`},
			{Action: "permit", Pattern: `display .*`},
			{Action: "permit", Pattern: `ping .*`},
			{Action: "permit", Pattern: `traceroute .*`},
			{Action: "permit", Pattern: `tracert .*`},
			{Action: "permit", Pattern: `terminal .*`},
			{Action: "permit", Pattern: `screen-length .*`},
			{Action: "permit", Pattern: `exit`},
			{Action: "permit", Pattern: `quit`},
			{Action: "permit", Pattern: `return`},
			{Action: "permit", Pattern: `end`},
			{Action: "permit", Pattern: `conf.*`},
			{Action: "permit", Pattern: `system-view`},
			{Action: "permit", Pattern: `undo .*`},
			{Action: "permit", Pattern: `interface .*`},
			{Action: "permit", Pattern: `router .*`},
			{Action: "permit", Pattern: `vlan .*`},
			{Action: "permit", Pattern: `write memory`},
			{Action: "permit", Pattern: `copy running-config .*`},
			{Action: "permit", Pattern: `save`},
			{Action: "permit", Pattern: `commit`},
			{Action: "deny", Pattern: `reload.*`},
			{Action: "deny", Pattern: `reboot.*`},
			{Action: "deny", Pattern: `write erase.*`},
			{Action: "deny", Pattern: `reset saved-configuration.*`},
			{Action: "deny", Pattern: `erase .*`},
			{Action: "deny", Pattern: `format .*`},
			{Action: "deny", Pattern: `delete .*`},
			{Action: "deny", Pattern: `install .*`},
			{Action: "deny", Pattern: `factoryres.*`},
		},
		Builtin: true,
	},
	{
		Name:          "cisco-admin",
		Platform:      "cisco-ios",
		Description:   "Cisco IOS/IOS-XE 管理员：配置与 write memory，拒绝 reload/write erase",
		DefaultAction: "deny",
		Entries: []model.CommandRule{
			{Action: "permit", Pattern: `show .*`},
			{Action: "permit", Pattern: `ping .*`},
			{Action: "permit", Pattern: `traceroute .*`},
			{Action: "permit", Pattern: `terminal .*`},
			{Action: "permit", Pattern: `exit`},
			{Action: "permit", Pattern: `end`},
			{Action: "permit", Pattern: `disable`},
			{Action: "permit", Pattern: `conf.*`},
			{Action: "permit", Pattern: `interface .*`},
			{Action: "permit", Pattern: `router .*`},
			{Action: "permit", Pattern: `vlan .*`},
			{Action: "permit", Pattern: `write memory`},
			{Action: "deny", Pattern: `reload.*`},
			{Action: "deny", Pattern: `write erase.*`},
			{Action: "deny", Pattern: `erase .*`},
			{Action: "deny", Pattern: `format .*`},
			{Action: "deny", Pattern: `delete .*`},
		},
		Builtin: true,
	},
	{
		Name:          "huawei-admin",
		Platform:      "huawei-vrp",
		Description:   "华为 VRP 管理员：system-view/undo/save/commit，拒绝 reboot/reset saved-configuration",
		DefaultAction: "deny",
		Entries: []model.CommandRule{
			{Action: "permit", Pattern: `display .*`},
			{Action: "permit", Pattern: `ping .*`},
			{Action: "permit", Pattern: `tracert .*`},
			{Action: "permit", Pattern: `screen-length .*`},
			{Action: "permit", Pattern: `quit`},
			{Action: "permit", Pattern: `return`},
			{Action: "permit", Pattern: `system-view`},
			{Action: "permit", Pattern: `undo .*`},
			{Action: "permit", Pattern: `interface .*`},
			{Action: "permit", Pattern: `save`},
			{Action: "permit", Pattern: `commit`},
			{Action: "deny", Pattern: `reboot.*`},
			{Action: "deny", Pattern: `reset saved-configuration.*`},
			{Action: "deny", Pattern: `format .*`},
			{Action: "deny", Pattern: `delete .*`},
		},
		Builtin: true,
	},
	{
		Name:          "cisco-nxos-admin",
		Platform:      "cisco-nxos",
		Description:   "Cisco NX-OS 管理员：配置/feature/vlan 与 copy run start；模板特权级别 5（network-operator 角色，priv 15 会绕过命令授权）",
		DefaultAction: "deny",
		Entries: []model.CommandRule{
			{Action: "permit", Pattern: `show .*`},
			{Action: "permit", Pattern: `ping .*`},
			{Action: "permit", Pattern: `traceroute .*`},
			{Action: "permit", Pattern: `terminal .*`},
			{Action: "permit", Pattern: `exit`},
			{Action: "permit", Pattern: `end`},
			{Action: "permit", Pattern: `configure terminal|conf t`},
			{Action: "permit", Pattern: `interface .*`},
			{Action: "permit", Pattern: `feature .*`},
			{Action: "permit", Pattern: `vlan .*`},
			{Action: "permit", Pattern: `router .*`},
			{Action: "permit", Pattern: `route-map .*`},
			{Action: "permit", Pattern: `copy running-config startup-config`},
			{Action: "deny", Pattern: `reload.*`},
			{Action: "deny", Pattern: `write erase.*`},
			{Action: "deny", Pattern: `erase .*`},
			{Action: "deny", Pattern: `install .*`},
		},
		Builtin: true,
	},
	{
		Name:          "cisco-asa-admin",
		Platform:      "cisco-asa",
		Description:   "Cisco ASA 管理员：配置与 write memory，拒绝 reload/write erase（模板特权级别 15 + auto-enable）",
		DefaultAction: "deny",
		Entries: []model.CommandRule{
			{Action: "permit", Pattern: `show .*`},
			{Action: "permit", Pattern: `ping .*`},
			{Action: "permit", Pattern: `traceroute .*`},
			{Action: "permit", Pattern: `terminal .*`},
			{Action: "permit", Pattern: `exit`},
			{Action: "permit", Pattern: `configure terminal`},
			{Action: "permit", Pattern: `no .*`},
			{Action: "permit", Pattern: `aaa-server .*`},
			{Action: "permit", Pattern: `aaa authentication .*`},
			{Action: "permit", Pattern: `aaa authorization .*`},
			{Action: "permit", Pattern: `username .*`},
			{Action: "permit", Pattern: `object-group .*`},
			{Action: "permit", Pattern: `object network .*`},
			{Action: "permit", Pattern: `access-list .*`},
			{Action: "permit", Pattern: `access-group .*`},
			{Action: "permit", Pattern: `write memory`},
			{Action: "permit", Pattern: `copy running-config startup-config`},
			{Action: "deny", Pattern: `reload.*`},
			{Action: "deny", Pattern: `write erase.*`},
			{Action: "deny", Pattern: `clear configure .*`},
			{Action: "deny", Pattern: `format .*`},
		},
		Builtin: true,
	},
	{
		// The platform's own account on devices (internal/devmgmt): what
		// it runs to change a key, and nothing else. Devices authorize
		// commands against this platform as a rule, so the account needs
		// exactly these.
		Name:          "key-rotation",
		Description:   "密钥轮换账号：平台登录设备更换 TACACS+ 密钥要用的命令，仅此而已；跨厂商通用",
		DefaultAction: "deny",
		Entries: []model.CommandRule{
			{Action: "permit", Pattern: `show version`},
			{Action: "permit", Pattern: `show running-config.*`},
			{Action: "permit", Pattern: `display version`},
			{Action: "permit", Pattern: `display current-configuration.*`},
			{Action: "permit", Pattern: `terminal length 0`},
			{Action: "permit", Pattern: `terminal pager 0`},
			{Action: "permit", Pattern: `terminal width .*`},
			{Action: "permit", Pattern: `screen-length 0 temporary`},
			{Action: "permit", Pattern: `configure terminal`},
			{Action: "permit", Pattern: `tacacs server .*`},
			{Action: "permit", Pattern: `key .*`},
			{Action: "permit", Pattern: `tacacs-server host .*`},
			{Action: "permit", Pattern: `aaa-server .*`},
			{Action: "permit", Pattern: `write memory`},
			{Action: "permit", Pattern: `copy running-config startup-config`},
			{Action: "permit", Pattern: `test aaa.*`},
			{Action: "permit", Pattern: `test aaa-server .*`},
			{Action: "permit", Pattern: `system-view`},
			{Action: "permit", Pattern: `hwtacacs.*`},
			{Action: "permit", Pattern: `exit`},
			{Action: "permit", Pattern: `quit`},
			{Action: "permit", Pattern: `return`},
			{Action: "permit", Pattern: `end`},
			{Action: "permit", Pattern: `commit`},
			{Action: "permit", Pattern: `save`},
		},
		Builtin: true,
	},
}

// seedBuiltin seeds built-in rows and says whether it changed any — which
// is a configuration change: engines serving the old rows are told.
func (p *PG) seedBuiltin(ctx context.Context, table string, rows []func() (string, []any, string)) error {
	changed := false
	for _, row := range rows {
		columns, values, conflict := row()
		tag, err := p.pool.Exec(ctx, fmt.Sprintf(
			`INSERT INTO %s AS stored (%s) VALUES (%s) ON CONFLICT (name) DO UPDATE SET %s
             WHERE stored.builtin AND (stored.description,stored.default_action,stored.entries,stored.platform)
               IS DISTINCT FROM (excluded.description,excluded.default_action,excluded.entries,excluded.platform)`,
			table, columns, placeholders(len(values)), conflict), values...)
		if err != nil {
			return fmt.Errorf("store: seed %s: %w", table, err)
		}
		changed = changed || tag.RowsAffected() > 0
	}
	if changed {
		return p.withWrite(ctx, "built-in "+table+" brought up to date", func(pgx.Tx) error { return nil })
	}
	return nil
}

// placeholders is $1, $2, … for n values.
func placeholders(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = "$" + strconv.Itoa(i+1)
	}
	return strings.Join(parts, ",")
}

// EnsureBuiltinCommandSets reconciles shipped definitions and leaves user-defined sets alone.
func (p *PG) EnsureBuiltinCommandSets(ctx context.Context) error {
	// Trim built-in rows that a newer build no longer ships (the admin's
	// own sets are never touched).
	shipped := make([]string, len(BuiltinCommandSets))
	for i, cs := range BuiltinCommandSets {
		shipped[i] = cs.Name
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM command_sets WHERE builtin = true AND name <> ALL($1)`, shipped)
	if err != nil {
		return fmt.Errorf("store: trim builtin command sets: %w", err)
	}
	rows := make([]func() (string, []any, string), 0, len(BuiltinCommandSets))
	for _, cs := range BuiltinCommandSets {
		rows = append(rows, func() (string, []any, string) {
			entries, err := json.Marshal(cs.Entries)
			if err != nil {
				entries = []byte("[]")
			}
			return "name, description, default_action, entries, platform, builtin",
				[]any{cs.Name, cs.Description, cs.DefaultAction, entries, cs.Platform, true},
				"description = EXCLUDED.description, default_action = EXCLUDED.default_action, " +
					"entries = EXCLUDED.entries, platform = EXCLUDED.platform"
		})
	}
	if err := p.seedBuiltin(ctx, "command_sets", rows); err != nil {
		return err
	}
	if tag.RowsAffected() > 0 {
		return p.withWrite(ctx, "built-in command sets a newer build no longer ships removed", func(pgx.Tx) error { return nil })
	}
	return nil
}

// DeleteCommandSet removes one command set.
func (p *PG) DeleteCommandSet(ctx context.Context, name string) error {
	return p.withWrite(ctx, "command set delete: "+name, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM command_sets WHERE name = $1 AND NOT builtin`, name)
		if err != nil {
			return fmt.Errorf("store: delete command set: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// BuiltinTacacsProfiles are seeded at startup: one admin template per
// vendor OS Halocta Auth has verified, with the privilege level that platform
// actually honours, plus a read-only operator. Referenced command sets
// ship alongside them (see BuiltinCommandSets).
var BuiltinTacacsProfiles = []model.TacacsProfile{
	{Name: "fortigate-super-admin", Description: "FortiGate 全权管理员 · super_admin", Args: []string{"admin_prof=super_admin"}, Builtin: true},
	{Name: "fortigate-readonly", Description: "FortiGate 全局只读 · super_admin_readonly", Args: []string{"admin_prof=super_admin_readonly"}, Builtin: true},
	{Name: "cisco-admin", Description: "Cisco IOS/IOS-XE 管理员（15 = 全权）",
		PrivLvl: privLvl(15), CommandSet: "cisco-admin", Builtin: true},
	{Name: "nxos-admin", Description: "Cisco NX-OS 管理员（角色 network-operator；priv 15 会绕过命令授权）",
		PrivLvl: privLvl(5), CommandSet: "cisco-nxos-admin", Builtin: true},
	{Name: "huawei-admin", Description: "华为管理员（最高级别 3）",
		PrivLvl: privLvl(3), CommandSet: "huawei-admin", Builtin: true},
	{Name: "asa-admin", Description: "Cisco ASA 管理员（15 + auto-enable 直接进入 #）",
		PrivLvl: privLvl(15), CommandSet: "cisco-asa-admin", Builtin: true},
	{Name: "readonly", Description: "只读巡检（跨厂商 1 级）",
		PrivLvl: privLvl(1), CommandSet: "network-operator", Builtin: true},
	// For the account the platform logs in to devices with, to change
	// their keys (docs/design.md, section 3.3). 15 everywhere: NX-OS does
	// not authorize a level-15 account command by command, the others do.
	{Name: "key-rotation", Description: "密钥轮换账号（平台登录设备换密钥；命令由「密钥轮换」命令集限定）",
		PrivLvl: privLvl(15), CommandSet: "key-rotation", Builtin: true},
	// The same for NX-OS, where configuration commands are judged by role
	// and never by TACACS+: the account has to be network-admin there.
	{Name: "key-rotation-nxos", Description: "密钥轮换账号 · NX-OS（network-admin 角色：NX-OS 的配置命令只认角色）",
		PrivLvl: privLvl(15), CommandSet: "key-rotation", Args: []string{"nxos-role=network-admin"}, Builtin: true},
}

func privLvl(n int) *int { return &n }

// EnsureBuiltinTacacsProfiles refreshes shipped profiles without changing user-defined profiles.
func (p *PG) EnsureBuiltinTacacsProfiles(ctx context.Context) error {
	shipped := make([]string, len(BuiltinTacacsProfiles))
	for i, pr := range BuiltinTacacsProfiles {
		shipped[i] = pr.Name
	}
	if _, err := p.pool.Exec(ctx,
		`DELETE FROM tacacs_profiles WHERE builtin = true AND name <> ALL($1)`, shipped); err != nil {
		return fmt.Errorf("store: trim builtin tacacs profiles: %w", err)
	}
	for _, pr := range BuiltinTacacsProfiles {
		args := pr.Args
		if args == nil {
			args = []string{} // NOT NULL text[] column rejects NULL
		}
		if _, err := p.pool.Exec(ctx, `
			INSERT INTO tacacs_profiles (name, description, priv_lvl, command_set, args, builtin)
			VALUES ($1, $2, $3, $4, $5, true)
			ON CONFLICT (name) DO UPDATE SET
				description = EXCLUDED.description, priv_lvl = EXCLUDED.priv_lvl,
				command_set = EXCLUDED.command_set, args = EXCLUDED.args
			WHERE tacacs_profiles.builtin AND (tacacs_profiles.description,tacacs_profiles.priv_lvl,tacacs_profiles.command_set,tacacs_profiles.args) IS DISTINCT FROM (excluded.description,excluded.priv_lvl,excluded.command_set,excluded.args)`,
			pr.Name, pr.Description, pr.PrivLvl, pr.CommandSet, args); err != nil {
			return fmt.Errorf("store: seed tacacs profile %s: %w", pr.Name, err)
		}
	}
	return nil
}

// UpsertTacacsProfile inserts or updates one TACACS+ admin profile.
func (p *PG) UpsertTacacsProfile(ctx context.Context, pr model.TacacsProfile) error {
	if pr.Args == nil {
		pr.Args = []string{} // NOT NULL text[] column rejects NULL
	}
	return p.withWrite(ctx, "tacacs profile upsert: "+pr.Name, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "tacacs_profiles", "name", pr.Name); err != nil {
			return err
		}
		var builtin bool
		if err := tx.QueryRow(ctx,
			`SELECT builtin FROM tacacs_profiles WHERE name = $1`, pr.Name).Scan(&builtin); err != nil {
			if err == pgx.ErrNoRows {
				builtin = false
			} else {
				return fmt.Errorf("store: upsert tacacs profile: %w", err)
			}
		}
		if builtin {
			return ErrReadOnly
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO tacacs_profiles (name, description, priv_lvl, command_set, idle_timeout, session_timeout, args, enable_password)
			VALUES ($1, $2, $3, $4, $5, $6, $7, halocta_write_text('shell:'||$1,$8))
			ON CONFLICT (name) DO UPDATE SET
				description = EXCLUDED.description, priv_lvl = EXCLUDED.priv_lvl,
				command_set = EXCLUDED.command_set, idle_timeout = EXCLUDED.idle_timeout,
				session_timeout = EXCLUDED.session_timeout, args = EXCLUDED.args,
				enable_password = EXCLUDED.enable_password`,
			pr.Name, pr.Description, pr.PrivLvl, pr.CommandSet, pr.IdleTimeout,
			pr.SessionTimeout, pr.Args, pr.EnablePassword)
		if err != nil {
			return fmt.Errorf("store: upsert tacacs profile: %w", err)
		}
		return nil
	})
}

// DeleteTacacsProfile removes one TACACS+ admin profile.
func (p *PG) DeleteTacacsProfile(ctx context.Context, name string) error {
	return p.withWrite(ctx, "tacacs profile delete: "+name, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM tacacs_profiles WHERE name = $1 AND NOT builtin`, name)
		if err != nil {
			return fmt.Errorf("store: delete tacacs profile: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpsertRadiusProfile inserts or updates one RADIUS access profile.
func (p *PG) UpsertRadiusProfile(ctx context.Context, pr model.RadiusProfile) error {
	return p.withWrite(ctx, "radius profile upsert: "+pr.Name, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "radius_profiles", "name", pr.Name); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO radius_profiles (name, description, vlan, session_timeout, filter_id, vendor_attributes, network_grant)
			VALUES ($1, $2, $3, $4, $5, COALESCE($6::jsonb, '{}'), $7)
			ON CONFLICT (name) DO UPDATE SET
				description = EXCLUDED.description, vlan = EXCLUDED.vlan,
				session_timeout = EXCLUDED.session_timeout, filter_id = EXCLUDED.filter_id,
				vendor_attributes = EXCLUDED.vendor_attributes, network_grant = EXCLUDED.network_grant`,
			pr.Name, pr.Description, pr.VLAN, pr.SessionTimeout, pr.FilterID, pr.VendorAttributes, pr.RadiusNetworkGrant)
		if err != nil {
			return fmt.Errorf("store: upsert radius profile: %w", err)
		}
		return nil
	})
}

// DeleteRadiusProfile removes one RADIUS access profile.
func (p *PG) DeleteRadiusProfile(ctx context.Context, name string) error {
	return p.withWrite(ctx, "radius profile delete: "+name, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM radius_profiles WHERE name = $1`, name)
		if err != nil {
			return fmt.Errorf("store: delete radius profile: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpsertTimeRange inserts or updates one time range.
func (p *PG) UpsertTimeRange(ctx context.Context, tr model.TimeRange) error {
	return p.withWrite(ctx, "time range upsert: "+tr.Name, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "time_ranges", "name", tr.Name); err != nil {
			return err
		}
		// An omitted weekday list means every day; the NOT NULL column
		// rejects NULL, so it is stored as an empty list.
		_, err := tx.Exec(ctx, `
			INSERT INTO time_ranges (name, weekdays, start_time, end_time, tz)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (name) DO UPDATE SET
				weekdays = EXCLUDED.weekdays, start_time = EXCLUDED.start_time,
				end_time = EXCLUDED.end_time, tz = EXCLUDED.tz`,
			tr.Name, orEmpty(tr.Weekdays), tr.Start, tr.End, tr.TZ)
		if err != nil {
			return fmt.Errorf("store: upsert time range: %w", err)
		}
		return nil
	})
}

// DeleteTimeRange removes one time range.
func (p *PG) DeleteTimeRange(ctx context.Context, name string) error {
	return p.withWrite(ctx, "time range delete: "+name, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM time_ranges WHERE name = $1`, name)
		if err != nil {
			return fmt.Errorf("store: delete time range: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// WriteAuthLog batch-loads authentication attempt outcomes.
func (p *PG) WriteAuthLog(ctx context.Context, events []model.AuthEvent) error {
	return copyAuthn(ctx, p.pool, "", events)
}

// AuthLogFilter narrows LookupAuthLog; zero fields match everything.
type AuthLogFilter struct {
	AccessType  string
	Method      string
	Username    string
	Result      string // exact outcome, or "failure" for every non-success outcome
	Protocol    string // tacacs | radius
	Node        string
	NASIP       string
	EndpointMAC string // normalized client MAC from RADIUS endpoint_info
	Q           string // lower-cased substring on username and addresses
	From        time.Time
	To          time.Time
	Site        string
	Limit       int
	// NotUser, when set, leaves one user out: the platform's own test
	// logins, which are in the log but are nobody's failure.
	NotUser string
}

// LookupAuthLog returns the newest authentication outcomes.
func (p *PG) LookupAuthLog(ctx context.Context, f AuthLogFilter) ([]model.AuthEvent, error) {
	if f.Protocol == "sso" {
		// SSO records have no verifiable site ownership.
		if managementSites(ctx) != nil {
			return []model.AuthEvent{}, nil
		}
		return p.lookupSSOLog(ctx, f)
	}
	if f.Protocol == "" || f.Protocol == "radius" {
		events, err := p.lookupNetworkAuth(ctx, f, authHistoricalDHCP)
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.Code == "42P01" || pgErr.Code == "42501") {
			events, err = p.lookupNetworkAuth(ctx, f, strings.Replace(authHistoricalDHCP, sampledDHCPEvidence, liveDHCPEvidence, 1))
		}
		// A connected management database may predate endpoint or DHCP tables,
		// or grant only basic log access. Preserve its original audit rows.
		if !errors.As(err, &pgErr) || (pgErr.Code != "42P01" && pgErr.Code != "42703" && pgErr.Code != "42501") {
			return events, err
		}
	}
	return p.lookupNetworkAuth(ctx, f, "")
}

func (p *PG) lookupNetworkAuth(ctx context.Context, f AuthLogFilter, evidenceSQL string) ([]model.AuthEvent, error) {
	const fields = `ts, node_id, protocol, username, nas_ip, port, rem_addr, method, result, reason, site, source, key_used, server`
	filters := ` FROM authn_logs
		WHERE ($1 = '' OR username = $1)
		  AND ($2 = '' OR result = $2 OR ($2 = 'failure' AND result <> 'success'))
		  AND ($3 = '' OR protocol = $3) AND ($4 = '' OR node_id = $4)
		  AND ($5 = '' OR nas_ip = $5)
		  AND ($6 = '0001-01-01 00:00:00Z'::timestamptz OR ts >= $6)
		  AND ($7 = '0001-01-01 00:00:00Z'::timestamptz OR ts < $7)
		  AND ($10 = '' OR site = $10 OR ($10 = '-' AND site = ''))
          AND ($15::text[] IS NULL OR (site<>'' AND site=ANY($15)))
		  AND ($11 = '' OR username <> $11) AND ($12 = '' OR method = $12)
		  AND ($13 = '' OR (protocol = 'radius' AND to_jsonb(authn_logs)->'endpoint_info'->>'mac' = $13))`
	if f.AccessType != "" {
		// Logs from older remote databases may lack the endpoint_info column.
		expr := accessTypeSQL
		if evidenceSQL == "" {
			expr = strings.ReplaceAll(expr, "endpoint_info", "(to_jsonb(authn_logs)->'endpoint_info')")
		}
		filters += " AND (" + expr + ") = ANY($14::text[])"
	} else {
		filters += " AND $14::text[] IS NULL"
	}
	const search = `$8 = '' OR position($8 in lower(concat_ws(' ',username,nas_ip,port,rem_addr,to_jsonb(authn_logs)->>'endpoint_info')))>0`
	query := "SELECT " + fields + ", to_jsonb(authn_logs)->'endpoint_info', ''" + filters + " AND (" + search + ") ORDER BY ts DESC LIMIT $9"
	var accessTypes []string
	if f.AccessType == "vpn" {
		accessTypes = model.VPNAccessTypes()
	} else if f.AccessType != "" {
		accessTypes = []string{f.AccessType}
	}
	args := []any{f.Username, f.Result, f.Protocol, f.Node, f.NASIP, f.From, f.To, f.Q, f.Limit, f.Site, f.NotUser, f.Method, f.EndpointMAC, accessTypes, managementSites(ctx)}
	if evidenceSQL != "" {
		ip, err := netip.ParseAddr(f.Q)
		args = append(args, err == nil && ip.Is4())
		query = `WITH candidates AS MATERIALIZED (
			SELECT ` + fields + `, endpoint_info AS endpoint, (` + search + `) AS matches_text` + filters + `
			AND ((` + search + `) OR ($16 AND protocol='radius' AND result='success' AND EXISTS (
				SELECT FROM acct_radius hit WHERE hit.username=authn_logs.username AND hit.framed_ip=$8
				  AND hit.site=authn_logs.site AND hit.node_id=authn_logs.node_id AND hit.nas_ip=authn_logs.nas_ip
				  AND hit.endpoint_info->>'mac'=authn_logs.endpoint_info->>'mac'
				  AND hit.ts BETWEEN authn_logs.ts AND authn_logs.ts + interval '25 hours')))
			ORDER BY ts DESC LIMIT CASE WHEN $16 THEN NULL ELSE $9::bigint END
		), matches AS MATERIALIZED (
			SELECT a.*, accounting.ip AS client_ip FROM candidates a ` + authAccountingClient + `
			WHERE a.matches_text OR accounting.ip=$8 ORDER BY a.ts DESC LIMIT $9
		)
		SELECT ` + fields + `, CASE WHEN dhcp.profile IS NULL THEN a.endpoint - 'dhcp'
			ELSE (a.endpoint - 'dhcp') || jsonb_build_object('dhcp',dhcp.profile) END, COALESCE(a.client_ip,'')
		FROM matches a ` + evidenceSQL + ` ORDER BY a.ts DESC`
	}
	rows, err := p.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: lookup authn: %w", err)
	}
	defer rows.Close()
	var out []model.AuthEvent
	for rows.Next() {
		var e model.AuthEvent
		if err := rows.Scan(&e.Time, &e.Node, &e.Protocol, &e.Username, &e.NASIP,
			&e.Port, &e.RemAddr, &e.Method, &e.Result, &e.Reason, &e.Site, &e.Source, &e.KeyUsed, &e.Server, &e.Endpoint, &e.ClientIP); err != nil {
			return nil, fmt.Errorf("store: authn row: %w", err)
		}
		e.ClientIP = radiusClientIPv4(e.ClientIP)
		if e.ClientIP != "" {
			e.ClientIPSource = "accounting"
		}
		if e.Endpoint != nil && e.Endpoint.DHCP != nil {
			e.Endpoint.DHCP.RefineFingerprint()
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// UpsertEndpoint inserts or updates one MAB endpoint.
func (p *PG) UpsertEndpoint(ctx context.Context, ep model.Endpoint) error {
	if ep.Groups == nil {
		ep.Groups = []string{}
	}
	return p.withWrite(ctx, "endpoint upsert: "+ep.MAC, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "endpoints", "mac", ep.MAC); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO endpoints (mac, name, description, groups, enabled, device_type)
			VALUES ($1, $2, $3, $4, $5,$6)
			ON CONFLICT (mac) DO UPDATE SET
				name = EXCLUDED.name, description = EXCLUDED.description,
				groups = EXCLUDED.groups, enabled = EXCLUDED.enabled, device_type=EXCLUDED.device_type`,
			ep.MAC, ep.Name, ep.Description, ep.Groups, ep.Enabled, ep.DeviceType)
		if err != nil {
			return fmt.Errorf("store: upsert endpoint: %w", err)
		}
		return nil
	})
}

// DeleteEndpoint removes one MAB endpoint.
func (p *PG) DeleteEndpoint(ctx context.Context, mac string) error {
	return p.withWrite(ctx, "endpoint delete: "+mac, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM endpoints WHERE mac = $1`, mac)
		if err != nil {
			return fmt.Errorf("store: delete endpoint: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// UpdateAdminPassword sets a new password hash and drops all sessions.
func (p *PG) UpdateAdminPassword(ctx context.Context, username, hash string) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	tag, err := tx.Exec(ctx, `UPDATE admin_accounts SET password_hash = $1 WHERE username = $2`, hash, username)
	if err != nil {
		return fmt.Errorf("store: update admin password: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM admin_sessions WHERE username = $1`, username); err != nil {
		return fmt.Errorf("store: revoke sessions: %w", err)
	}
	return tx.Commit(ctx)
}

// ImportConfig replaces all configuration in one transaction. The import
// format matches the export endpoint's "config" field.
func (p *PG) ImportConfig(ctx context.Context, cfg model.Config) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: begin import: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck

	// An import is a configuration writer too: take the same turn as the
	// single-object writers, or its version number can collide with theirs.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, configWriteLock); err != nil {
		return fmt.Errorf("store: lock configuration: %w", err)
	}

	if err := permitDevices(ctx, tx, cfg.Devices); err != nil {
		return err
	}

	if len(cfg.Devices) > 0 && len(cfg.Users)+len(cfg.DirectoryUsers)+len(cfg.Policies) == 0 {
		var existing bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM users) OR EXISTS(SELECT FROM directory_users) OR EXISTS(SELECT FROM policies)").Scan(&existing); err != nil {
			return err
		}
		if existing {
			return ErrRestoreWouldClear
		}
	}
	// Configuration imports replace user and source rows. Keep live MFA state
	// for surviving identities, including enrollment/rotation in progress.
	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE imported_mfa ON COMMIT DROP AS SELECT * FROM mfa_accounts FOR UPDATE"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "CREATE TEMP TABLE imported_directory_users ON COMMIT DROP AS SELECT * FROM directory_users FOR UPDATE"); err != nil {
		return err
	}
	if err := saveEndpointPolicyGroups(ctx, tx, cfg.EndpointGroups, cfg.Policies); err != nil {
		return err
	}
	// Older exports omit device sites. Preserve confirmed assignments for matching names.
	rows, err := tx.Query(ctx, "SELECT name, site FROM devices WHERE site IS NOT NULL")
	if err != nil {
		return err
	}
	priorSites := map[string]string{}
	for rows.Next() {
		var name, site string
		if err := rows.Scan(&name, &site); err != nil {
			rows.Close()
			return err
		}
		priorSites[name] = site
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	tables := []string{
		"users", "devices", "policies", "identity_sources",
		"command_sets", "tacacs_profiles", "radius_profiles",
		"time_ranges", "endpoints", "identity_sequences", "log_targets",
	}
	for _, t := range tables {
		if _, err := tx.Exec(ctx, "DELETE FROM "+t); err != nil {
			return fmt.Errorf("store: clear %s: %w", t, err)
		}
	}

	for _, u := range cfg.Users {
		if _, err := tx.Exec(ctx, `
			INSERT INTO users (username, full_name, groups, password_hash, nt_hash, mfa_secret, disabled, tz,expires_at,email)
			VALUES ($1,$2,$3,$4,halocta_write_text('nt:'||$1,$5),halocta_write_text('local-factor:'||$1,$6),$7,$8,$9,$10)`,
			u.Username, u.FullName, orEmpty(u.Groups), u.Hash, u.NTHash, u.MFASecret, u.Disabled, u.TZ, u.ExpiresAt, u.Email); err != nil {
			return fmt.Errorf("store: import user %s: %w", u.Username, err)
		}
	}
	// User groups ride along when the export carries them; an import
	// without them (an older export) leaves the existing groups in place.
	if len(cfg.UserGroups) > 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM user_groups`); err != nil {
			return fmt.Errorf("store: clear user_groups: %w", err)
		}
		for _, g := range cfg.UserGroups {
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_groups (name, parent, description, tz) VALUES ($1,$2,$3,$4)`,
				g.Name, g.Parent, g.Description, g.TZ); err != nil {
				return fmt.Errorf("store: import user group %s: %w", g.Name, err)
			}
		}
	}
	for _, d := range cfg.Devices {
		if d.Site == "" {
			d.Site = priorSites[d.Name]
		}
		if _, err := tx.Exec(ctx, insertDeviceSQL,
			deviceValues(d)...); err != nil {
			return fmt.Errorf("store: import device %s: %w", d.Name, err)
		}
	}
	for _, d := range cfg.Devices {
		if d.ParentDevice == "" {
			continue
		}
		if err := prepareDeviceAddress(ctx, tx, &d, ""); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE devices SET site=NULLIF($2,''),vendor=$3 WHERE name=$1", d.Name, d.Site, d.Vendor); err != nil {
			return err
		}
	}
	if cfg.AccessPoints == nil {
		cfg.AccessPoints, err = readAccessPoints(ctx, tx)
		if err != nil {
			return err
		}
	}
	if err = saveAccessPoints(ctx, tx, cfg.AccessPoints); err != nil {
		return err
	}
	for _, p := range cfg.Policies {
		if err := p.ValidateAccessType(); err != nil {
			return err
		}
		match, _ := json.Marshal(p.Match)
		outputs, _ := json.Marshal(p.Outputs)
		if _, err := tx.Exec(ctx, `
			INSERT INTO policies (name, priority, enabled, match, allow, outputs)
			VALUES ($1,$2,$3,$4,$5,$6)`,
			p.Name, p.Priority, p.Enabled, match, p.Allow, outputs); err != nil {
			return fmt.Errorf("store: import policy %s: %w", p.Name, err)
		}
	}
	for _, src := range cfg.IdentitySources {
		if err := src.ValidateDirectoryTransport(); err != nil {
			return err
		}
		src = src.WithLegacyTransport()
		gm, _ := json.Marshal(src.GroupMap)
		if gm == nil {
			gm = []byte("{}")
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO identity_sources (name, type, url, bind_dn, bind_password, base_dn, user_filter, group_map, default_groups, start_tls, ca_cert, servers, allow_insecure_bind)
			VALUES ($1,$2,$3,$4,halocta_write_text('ldap:'||$1,$5),$6,$7,$8,$9,$10,$11,$12::jsonb,$13)`,
			src.Name, src.Type, src.URL, src.BindDN, src.BindPassword, src.BaseDN, src.UserFilter, gm, orEmpty(src.DefaultGroups), src.StartTLS, src.CACert, serversJSON(src), src.AllowInsecureBind); err != nil {
			return fmt.Errorf("store: import identity_source %s: %w", src.Name, err)
		}
	}
	for _, cs := range cfg.CommandSets {
		entries, _ := json.Marshal(cs.Entries)
		if entries == nil {
			entries = []byte("[]")
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO command_sets (name, description, default_action, entries, platform, builtin)
			VALUES ($1,$2,$3,$4,$5,$6)`,
			cs.Name, cs.Description, cs.DefaultAction, entries, cs.Platform, cs.Builtin); err != nil {
			return fmt.Errorf("store: import command_set %s: %w", cs.Name, err)
		}
	}
	for _, pr := range cfg.TacacsProfiles {
		if _, err := tx.Exec(ctx, `
			INSERT INTO tacacs_profiles (name, description, priv_lvl, command_set, idle_timeout, session_timeout, args, enable_password, builtin)
			VALUES ($1,$2,$3,$4,$5,$6,$7,halocta_write_text('shell:'||$1,$8),$9)`,
			pr.Name, pr.Description, pr.PrivLvl, pr.CommandSet, pr.IdleTimeout, pr.SessionTimeout, orEmpty(pr.Args), pr.EnablePassword, pr.Builtin); err != nil {
			return fmt.Errorf("store: import tacacs_profile %s: %w", pr.Name, err)
		}
	}
	for _, pr := range cfg.RadiusProfiles {
		if _, err := tx.Exec(ctx, `
			INSERT INTO radius_profiles (name, description, vlan, session_timeout, filter_id, vendor_attributes, network_grant)
			VALUES ($1,$2,$3,$4,$5, COALESCE($6::jsonb, '{}'), $7)`,
			pr.Name, pr.Description, pr.VLAN, pr.SessionTimeout, pr.FilterID, pr.VendorAttributes, pr.RadiusNetworkGrant); err != nil {
			return fmt.Errorf("store: import radius_profile %s: %w", pr.Name, err)
		}
	}
	for _, tr := range cfg.TimeRanges {
		if _, err := tx.Exec(ctx, `
			INSERT INTO time_ranges (name, weekdays, start_time, end_time, tz)
			VALUES ($1,$2,$3,$4,$5)`,
			tr.Name, orEmpty(tr.Weekdays), tr.Start, tr.End, tr.TZ); err != nil {
			return fmt.Errorf("store: import time_range %s: %w", tr.Name, err)
		}
	}
	for _, ep := range cfg.Endpoints {
		if _, err := tx.Exec(ctx, `
			INSERT INTO endpoints (mac, name, description, groups, enabled, device_type)
			VALUES ($1,$2,$3,$4,$5,$6)`,
			ep.MAC, ep.Name, ep.Description, orEmpty(ep.Groups), ep.Enabled, ep.DeviceType); err != nil {
			return fmt.Errorf("store: import endpoint %s: %w", ep.MAC, err)
		}
	}
	for _, s := range cfg.IdentitySequences {
		if _, err := tx.Exec(ctx, `
			INSERT INTO identity_sequences (name, description, sources)
			VALUES ($1,$2,$3)`,
			s.Name, s.Description, orEmpty(s.Sources)); err != nil {
			return fmt.Errorf("store: import identity sequence %s: %w", s.Name, err)
		}
	}
	for _, lt := range cfg.LogTargets {
		if _, err := tx.Exec(ctx, `
			INSERT INTO log_targets (name, type, host, port, transport, severity, enabled)
			VALUES ($1,'syslog',$2,$3,$4,$5,$6)`,
			lt.Name, lt.Host, lt.Port, lt.Transport, lt.Severity, lt.Enabled); err != nil {
			return fmt.Errorf("store: import log target %s: %w", lt.Name, err)
		}
	}
	if err := cfg.MFAProtocols.Validate(); err != nil {
		return err
	}
	for _, p := range cfg.Policies {
		if !p.Outputs.MFA.Valid() {
			return fmt.Errorf("invalid MFA mode in policy %q", p.Name)
		}
	}
	if cfg.MFAProtocols == nil {
		cfg.MFAProtocols = model.MFAProtocols{}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO settings(section,value) VALUES ('mfa-protocols',$1::jsonb) ON CONFLICT(section) DO UPDATE SET value=excluded.value`, cfg.MFAProtocols); err != nil {
		return err
	}
	if cfg.PortalPage != nil {
		if err := cfg.PortalPage.Validate(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO settings(section,value) VALUES ('portal-page',$1::jsonb) ON CONFLICT (section) DO UPDATE SET value=EXCLUDED.value`, cfg.PortalPage); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM settings WHERE section='portal-page'`); err != nil {
		return err
	}
	if err := cfg.RadiusAccessMappings.Validate(); err != nil {
		return err
	}
	if len(cfg.RadiusAccessMappings) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO settings(section,value) VALUES ('radius',jsonb_build_object('access_mappings',$1::jsonb))
			ON CONFLICT(section) DO UPDATE SET value=settings.value || EXCLUDED.value`, cfg.RadiusAccessMappings); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `UPDATE settings SET value=value-'access_mappings' WHERE section='radius' AND value ? 'access_mappings'`); err != nil {
		return err
	}
	if cfg.RadiusDictionary != nil {
		if err := cfg.RadiusDictionary.Validate(); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO settings (section, value) VALUES ('radius', jsonb_build_object('vendor_dictionary', $1::jsonb))
			ON CONFLICT (section) DO UPDATE SET value = settings.value || EXCLUDED.value`, cfg.RadiusDictionary); err != nil {
			return fmt.Errorf("store: import RADIUS dictionary: %w", err)
		}
	}

	if _, err := tx.Exec(ctx, `INSERT INTO directory_users SELECT d.* FROM imported_directory_users d
 JOIN identity_sources s ON s.name=d.source AND s.type='ad'`); err != nil {
		return err
	}
	for _, d := range cfg.DirectoryUsers {
		if d.Principal == "" || d.Username == "" || d.LoginName == "" {
			return errors.New("invalid directory user in import")
		}
		_, err := tx.Exec(ctx, `INSERT INTO directory_users (source,principal,username,login_name,disabled,expires_at,email,email_manual)
 SELECT name,$2,$3,$4,$5,$6,$7,$8 FROM identity_sources WHERE name=$1 AND type='ad' ON CONFLICT(source,principal) DO UPDATE SET disabled=excluded.disabled,expires_at=excluded.expires_at,email=excluded.email,email_manual=excluded.email_manual`, d.Source, d.Principal, d.Username, d.LoginName, d.Disabled, d.ExpiresAt, d.Email, d.EmailManual)
		if err != nil {
			return err
		}
	}
	// Validate approvals against the restored directory, including access
	// restrictions from the backup, before publishing the settings.
	if cfg.Portal != nil {
		if _, err := writePortalSettings(ctx, tx, *cfg.Portal, true); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM site_portal_profile_apps`); err != nil {
		return err
	} else if _, err := tx.Exec(ctx, `DELETE FROM settings WHERE section='portal'`); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mfa_accounts SELECT f.* FROM imported_mfa f
 WHERE (f.local_account IS NOT NULL AND EXISTS (SELECT 1 FROM users u WHERE u.username=f.local_account))
 OR (f.directory_source IS NOT NULL AND EXISTS (SELECT 1 FROM identity_sources s WHERE s.name=f.directory_source AND s.type='ad'))`); err != nil {
		return err
	}
	// Exported factors carry only identity references. Preserve existing
	// credentials and require fresh enrollment on a new installation.
	for _, f := range cfg.ManagedFactors {
		if _, err := tx.Exec(ctx, `INSERT INTO mfa_accounts(source,principal,username,local_account,directory_source,revision)
 SELECT $1,$2,$2,CASE WHEN $1='local' THEN $2 END,CASE WHEN $1<>'local' THEN $1 END,`+nextMFARevision+`
 WHERE ($1='local' AND EXISTS(SELECT 1 FROM users WHERE username=$2))
 OR ($1<>'local' AND EXISTS(SELECT 1 FROM identity_sources WHERE name=$1 AND type='ad'))
 ON CONFLICT DO NOTHING`, f.Source, f.Principal); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO config_versions (version, changelog) SELECT COALESCE(MAX(version),0)+1, 'config import' FROM config_versions`); err != nil {
		return fmt.Errorf("store: bump version: %w", err)
	}
	return tx.Commit(ctx)
}

// ReportSummary aggregates authentication statistics for a time period.
type ReportSummary struct {
	From           time.Time      `json:"from"`
	Until          time.Time      `json:"until"`
	Failures       ReviewSection  `json:"failures"`
	Denials        ReviewSection  `json:"denials"`
	Administration ReviewSection  `json:"administration"`
	TotalAuths     int            `json:"total_auths"`
	SuccessRate    float64        `json:"success_rate"`
	TopUsers       []UserCount    `json:"top_users"`
	TopFailures    []FailureEntry `json:"top_failures"`
	MethodDist     []MethodCount  `json:"method_dist"`
}

// UserCount counts authentications per user.
type UserCount struct {
	Username string `json:"username"`
	Count    int    `json:"count"`
	Success  int    `json:"success"`
}

// FailureEntry identifies a failure pattern.
type FailureEntry struct {
	Username string `json:"username"`
	Result   string `json:"result"`
	Count    int    `json:"count"`
}

// MethodCount counts authentications per method.
type MethodCount struct {
	Method string `json:"method"`
	Count  int    `json:"count"`
}

// LoadReport summarizes network and SSO authentication decisions.
func (p *PG) LoadReport(ctx context.Context, hours int) (ReportSummary, error) {
	var r ReportSummary
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return r, err
	}
	defer tx.Rollback(ctx)
	if err = tx.QueryRow(ctx, `SELECT now()`).Scan(&r.Until); err != nil {
		return r, err
	}
	r.From = r.Until.Add(-time.Duration(hours) * time.Hour)
	args := []any{r.From, r.Until, model.ProbeUser}
	const period = reviewAuthPeriod
	err = tx.QueryRow(ctx, `SELECT count(*),coalesce(round(100.0*count(*) FILTER (WHERE result='success')/nullif(count(*),0),1),100)`+period, args...).Scan(&r.TotalAuths, &r.SuccessRate)
	if err != nil {
		return r, err
	}
	rows, err := tx.Query(ctx, `SELECT username,count(*),count(*) FILTER (WHERE result='success')`+period+`GROUP BY username ORDER BY 2 DESC,1 LIMIT 10`, args...)
	if err != nil {
		return r, err
	}
	if r.TopUsers, err = pgx.CollectRows(rows, pgx.RowToStructByPos[UserCount]); err != nil {
		return r, err
	}
	rows, err = tx.Query(ctx, `SELECT username,result,count(*)`+period+`AND result<>'success' GROUP BY username,result ORDER BY 3 DESC,1,2 LIMIT 10`, args...)
	if err != nil {
		return r, err
	}
	if r.TopFailures, err = pgx.CollectRows(rows, pgx.RowToStructByPos[FailureEntry]); err != nil {
		return r, err
	}
	rows, err = tx.Query(ctx, `SELECT coalesce(method,'unknown'),count(*)`+period+`GROUP BY method ORDER BY 2 DESC,1`, args...)
	if err != nil {
		return r, err
	}
	if r.MethodDist, err = pgx.CollectRows(rows, pgx.RowToStructByPos[MethodCount]); err != nil {
		return r, err
	}

	for i, target := range []*ReviewSection{&r.Failures, &r.Denials, &r.Administration} {
		*target, err = loadReview(ctx, tx, r.From, r.Until, reviewQueries[i])
		if err != nil {
			return r, err
		}
	}
	return r, tx.Commit(ctx)
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// SessionCommand is one command in a session timeline.
type SessionCommand struct {
	Time string `json:"time"`
	Cmd  string `json:"cmd"`
}

// SessionDetail is the full timeline for one TACACS+ session.
type SessionDetail struct {
	SessionID string           `json:"session_id"`
	Username  string           `json:"username"`
	Port      string           `json:"port"`
	RemAddr   string           `json:"rem_addr"`
	StartTime string           `json:"start_time"`
	StopTime  string           `json:"stop_time,omitempty"`
	Duration  string           `json:"duration,omitempty"`
	Commands  []SessionCommand `json:"commands"`
}

// LookupSessionDetail returns the full command timeline for one session.
func (p *PG) LookupSessionDetail(ctx context.Context, sessionID string) (*SessionDetail, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT ts, kind, username, port, rem_addr, COALESCE(cmd, '') AS cmd,
		       (args @> ARRAY['service=shell']) AS is_shell
		FROM acct_tacacs
		WHERE session_id = $1::bigint
		ORDER BY ts ASC`, sessionID)
	if err != nil {
		return nil, fmt.Errorf("store: session detail: %w", err)
	}
	defer rows.Close()

	detail := &SessionDetail{SessionID: sessionID, Commands: []SessionCommand{}}
	var start, stop *time.Time
	for rows.Next() {
		var (
			ts      time.Time
			kind    string
			cmd     string
			isShell bool
		)
		if err := rows.Scan(&ts, &kind, &detail.Username, &detail.Port, &detail.RemAddr, &cmd, &isShell); err != nil {
			return nil, fmt.Errorf("store: session row: %w", err)
		}
		switch kind {
		case "start":
			t := ts
			start = &t
		case "stop":
			t := ts
			stop = &t
		}
		if cmd != "" {
			detail.Commands = append(detail.Commands, SessionCommand{
				Time: ts.UTC().Format(time.RFC3339),
				Cmd:  cmd,
			})
		}
	}
	if start != nil {
		detail.StartTime = start.UTC().Format(time.RFC3339)
		if stop != nil {
			detail.StopTime = stop.UTC().Format(time.RFC3339)
			d := stop.Sub(*start)
			detail.Duration = fmt.Sprintf("%dm%ds", int(d.Minutes()), int(d.Seconds())%60)
		}
	}
	return detail, rows.Err()
}

// AuthzLogFilter narrows LookupAuthzLog; zero fields match everything.
type AuthzLogFilter struct {
	Policy   string
	Protocol string
	Username string
	NASIP    string
	Result   string // permit | deny
	Kind     string // exec | command
	Cmd      string // substring match on the command line
	Q        string // lower-cased substring on username, command and addresses
	From, To time.Time
	Site     string
	Limit    int
}

// WriteAuthzLog batch-loads authorization decisions.
func (p *PG) WriteAuthzLog(ctx context.Context, events []model.AuthzEvent) error {
	return copyAuthz(ctx, p.pool, "", events)
}

// LookupAuthzLog returns the newest authorization decisions.
func (p *PG) LookupAuthzLog(ctx context.Context, f AuthzLogFilter) ([]model.AuthzEvent, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT ts, node_id, protocol, username, nas_ip, device, port, rem_addr,
			kind, cmd, result, reason, policy, detail, site
		FROM authz_logs
		WHERE ($1 = '' OR username = $1)
			AND ($2 = '' OR nas_ip = $2)
			AND ($3 = '' OR result = $3)
			AND ($4 = '' OR kind = $4)
			AND ($5 = '' OR position(lower($5) in lower(cmd)) > 0)
			AND ($6 = '' OR position($6 in lower(username || ' ' || nas_ip || ' ' || device || ' ' || cmd || ' ' || policy || ' ' || CASE WHEN protocol = 'radius' THEN detail ELSE '' END)) > 0)
			AND ($7 = '0001-01-01 00:00:00Z'::timestamptz OR ts >= $7)
			AND ($9 = '' OR site = $9 OR ($9 = '-' AND site = ''))
            AND ($13::text[] IS NULL OR (site<>'' AND site=ANY($13)))
		AND ($10 = '' OR protocol = $10)
        AND ($11 = '0001-01-01 00:00:00Z'::timestamptz OR ts < $11)
 AND ($12 = '' OR policy = $12)
 ORDER BY ts DESC LIMIT $8`,
		f.Username, f.NASIP, f.Result, f.Kind, f.Cmd, f.Q, f.From, f.Limit, f.Site, f.Protocol, f.To, f.Policy, managementSites(ctx))
	if err != nil {
		return nil, fmt.Errorf("store: lookup authz: %w", err)
	}
	defer rows.Close()
	var out []model.AuthzEvent
	for rows.Next() {
		var e model.AuthzEvent
		if err := rows.Scan(&e.Time, &e.Node, &e.Protocol, &e.Username, &e.NASIP, &e.Device,
			&e.Port, &e.RemAddr, &e.Kind, &e.Cmd, &e.Result, &e.Reason, &e.Policy, &e.Detail, &e.Site); err != nil {
			return nil, fmt.Errorf("store: authz row: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
