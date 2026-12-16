package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"halocta/internal/identity"
	"halocta/internal/model"
)

// Platform records: management accounts beyond the bootstrap admin,
// certificates, organizational groups, log targets and settings sections.

// CertRecord is one stored certificate. The private key is never persisted;
// generated keys are returned once to the caller.
type CertRecord struct {
	Name     string    `json:"name"`
	Type     string    `json:"type"` // eap | admin | portal | node | ca
	Subject  string    `json:"subject"`
	Issuer   string    `json:"issuer"`
	NotAfter time.Time `json:"not_after"`
	CertPEM  string    `json:"cert_pem"`
	// KeyPEM stores the private key. Only CAs persist their key (needed
	// to sign); leaf keys are returned once and never stored. The value
	// may be passphrase-encrypted by the API layer.
	KeyPEM    string    `json:"-"`
	CreatedAt time.Time `json:"-"`
	// Set by managed signing paths to keep issuance and CA removal mutually exclusive.
	SigningCA   string `json:"-"`
	SigningCert string `json:"-"`
}

// GroupRecord is one organizational group (device, endpoint or user flavor).
type GroupRecord struct {
	Name        string `json:"name"`
	Parent      string `json:"parent,omitempty"`
	Description string `json:"description,omitempty"`
	// TZ is the IANA time zone of a user group's members (other flavors
	// have no zone); a member without a zone of their own inherits it.
	TZ         string          `json:"tz,omitempty"`
	ADGroups   []ADGroupLink   `json:"ad_groups,omitempty"`
	ADChanges  []ADGroupChange `json:"ad_changes,omitempty"`
	CreateOnly bool            `json:"create_only,omitempty"`
	UpdateOnly bool            `json:"-"`
}

type ADGroupLink struct {
	Source string `json:"source"`
	identity.DirectoryGroup
}
type ADGroupChange struct {
	Source string `json:"source"`
	DN     string `json:"dn"`
	Linked bool   `json:"linked"`
}

var ErrGroupExists = errors.New("user group already exists")

// A legacy source may store JSON null instead of an empty mapping.
const adLinksSQL = `SELECT s.name AS source, link.key AS dn, target.name AS target
 FROM identity_sources s
 CROSS JOIN LATERAL jsonb_each(CASE WHEN jsonb_typeof(s.group_map)='object' THEN s.group_map ELSE '{}'::jsonb END) link
 CROSS JOIN LATERAL jsonb_array_elements_text(CASE WHEN jsonb_typeof(link.value)='array' THEN link.value ELSE '[]'::jsonb END) target(name)
 WHERE s.type='ad' AND link.key ~* '^cn='`

// LogTargetRecord is one external log destination.
type LogTargetRecord struct {
	Name      string `json:"name"`
	Type      string `json:"type"` // syslog
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Transport string `json:"transport"` // udp | tcp
	Severity  string `json:"severity"`  // info | notice | warning | err
	Enabled   bool   `json:"enabled"`
}

// groupTable maps a group flavor to its table.
func groupTable(kind string) (string, error) {
	switch kind {
	case "device":
		return "device_groups", nil
	case "endpoint":
		return "endpoint_groups", nil
	case "user":
		return "user_groups", nil
	}
	return "", fmt.Errorf("store: unknown group kind %q", kind)
}

// ── Admin accounts ──

// ListAdmins returns every management account.
func (p *PG) ListAdmins(ctx context.Context) ([]AdminAccount, error) {
	rows, err := p.pool.Query(ctx, `SELECT username, password_hash, role, source FROM admin_accounts ORDER BY username`)
	if err != nil {
		return nil, fmt.Errorf("store: list admins: %w", err)
	}
	defer rows.Close()
	var out []AdminAccount
	for rows.Next() {
		var a AdminAccount
		if err := rows.Scan(&a.Username, &a.Hash, &a.Role, &a.Source); err != nil {
			return nil, fmt.Errorf("store: scan admin: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EnsureExternalAdmin upserts the projection of a directory-authenticated
// administrator: no hash (credentials live in the identity source), the
// role refreshed from the group mapping at each login.
func (p *PG) EnsureExternalAdmin(ctx context.Context, username, role string) error {
	tag, err := p.pool.Exec(ctx, `
		INSERT INTO admin_accounts (username, password_hash, role, source)
		VALUES ($1, '', $2, 'external')
		ON CONFLICT (username) DO UPDATE SET role = $2 WHERE admin_accounts.source = 'external'`,
		username, role)
	if err != nil {
		return fmt.Errorf("store: ensure external admin: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errors.New("a local account owns this username")
	}
	return nil
}

var (
	ErrLastLocalAdmin   = errors.New("cannot remove or demote the last local administrator")
	ErrDirectoryAdmin   = errors.New("manage this directory account through management authentication")
	ErrNewAdminPassword = errors.New("password is required for a new account")
)

// Check the recovery account and perform the change under the same lock.
// Administrative writes are rare. Ordinary reads and logins can still read the table.
func (p *PG) changeAdmin(ctx context.Context, username string, keepsFullAccess bool, change func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE admin_accounts IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		if !keepsFullAccess {
			var last bool
			if err := tx.QueryRow(ctx, `SELECT count(*) = 1 AND coalesce(bool_or(username = $1), false)
				FROM admin_accounts WHERE source = 'local' AND role IN ('admin','super_admin')`, username).Scan(&last); err != nil {
				return err
			}
			if last {
				return ErrLastLocalAdmin
			}
		}
		return change(tx)
	})
}

func (p *PG) UpsertAdminAccount(ctx context.Context, username, hash, role string) error {
	return p.UpsertScopedAdminAccount(ctx, username, hash, role, AdminScope{}, 0)
}

func (p *PG) UpsertScopedAdminAccount(ctx context.Context, username, hash, role string, scope AdminScope, revision int64) error {
	return p.changeAdmin(ctx, username, role == "super_admin" || role == "admin", func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "admin_accounts", "username", username); err != nil {
			return err
		}
		var source, oldRole string
		err := tx.QueryRow(ctx, "SELECT source,role FROM admin_accounts WHERE username=$1 FOR UPDATE", username).Scan(&source, &oldRole)
		switch {
		case errors.Is(err, pgx.ErrNoRows) && hash == "":
			return ErrNewAdminPassword
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return err
		case source == "external":
			return ErrDirectoryAdmin
		}
		_, err = tx.Exec(ctx, `INSERT INTO admin_accounts (username,password_hash,role) VALUES ($1,$2,$3)
			ON CONFLICT (username) DO UPDATE SET password_hash=coalesce(nullif($2,''),admin_accounts.password_hash), role=$3`, username, hash, role)
		if err == nil && (revision != 0 || role != oldRole) {
			err = bindAdminScope(ctx, tx, username, role, scope, revision)
		}
		if err == nil && (hash != "" || role != oldRole || revision != 0) {
			_, err = tx.Exec(ctx, "DELETE FROM admin_sessions WHERE username=$1", username)
		}
		return err
	})
}

func (p *PG) DeleteAdminAccount(ctx context.Context, username string) error {
	return p.changeAdmin(ctx, username, false, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM admin_accounts WHERE username=$1", username)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ── Settings sections ──

// GetSetting returns one settings section, or ErrNotFound when unset.
func (p *PG) GetSetting(ctx context.Context, section string) (json.RawMessage, error) {
	var v json.RawMessage
	err := p.pool.QueryRow(ctx, `SELECT value FROM settings WHERE section = $1`, section).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get setting: %w", err)
	}
	return v, nil
}

// PutSetting stores one settings section atomically. Engines read their
// configuration from these sections too, so it is a configuration change
// like any other: it advances the version, or they would go on serving
// the old value until something else changed.
func lockRadiusIssuer(ctx context.Context, tx pgx.Tx, section string, value json.RawMessage) error {
	if section != "radius" {
		return nil
	}
	var config struct {
		CA string `json:"eap_ca"`
	}
	if err := json.Unmarshal(value, &config); err != nil {
		return err
	}
	if config.CA == "" {
		return nil
	}
	var found string
	return tx.QueryRow(ctx, "SELECT name FROM certificates WHERE name=$1 FOR SHARE", config.CA).Scan(&found)
}

// MergeSetting updates only the submitted protocol fields, including when two
// administrators edit different protocols in the same settings section.
func (p *PG) MergeSetting(ctx context.Context, section string, patch json.RawMessage) (json.RawMessage, error) {
	var merged json.RawMessage
	err := p.withWrite(ctx, "setting "+section, func(tx pgx.Tx) error {
		if section == "portal" {
			var portal model.PortalSettings
			if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT value FROM settings WHERE section='portal'),'{}'::jsonb) || $1::jsonb`, patch).Scan(&portal); err != nil {
				return err
			}
			var err error
			merged, err = writePortalSettings(ctx, tx, portal, false)
			return err
		}
		if err := lockRadiusIssuer(ctx, tx, section, patch); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO settings (section,value,updated_at) VALUES ($1,$2,now())
			ON CONFLICT(section) DO UPDATE SET value=settings.value || excluded.value, updated_at=now()
			RETURNING value`, section, patch).Scan(&merged); err != nil {
			return err
		}
		return nil
	})
	return merged, err
}

func (p *PG) PutSetting(ctx context.Context, section string, v json.RawMessage) error {
	const saveSetting = `INSERT INTO settings (section, value, updated_at) VALUES ($1, $2, now())
     ON CONFLICT (section) DO UPDATE SET value = $2, updated_at = now()`
	// These settings are local to management. Avoid sending
	// unrelated changes to every node or invalidating their config versions.
	if section == "admin" {
		return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, saveSetting, section, v); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `DELETE FROM admin_sessions s USING admin_accounts a
				WHERE s.username=a.username AND a.source='external'`)
			return err
		})
	}
	if section == "backup" || section == "system-domains" {
		_, err := p.pool.Exec(ctx, saveSetting, section, v)
		return err
	}
	if section == "portal" {
		_, err := p.PutPortalSettings(ctx, v)
		return err
	}
	return p.withWrite(ctx, "setting "+section, func(tx pgx.Tx) error {
		if section == "identity" {
			var settings struct {
				Default string `json:"default_sequence"`
			}
			if err := json.Unmarshal(v, &settings); err != nil {
				return ErrDefaultSequence
			}
			if settings.Default != "" {
				var exists bool
				if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM identity_sequences WHERE name=$1)", settings.Default).Scan(&exists); err != nil {
					return err
				}
				if !exists {
					return ErrDefaultSequence
				}
			}
		}
		if err := lockRadiusIssuer(ctx, tx, section, v); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, saveSetting, section, v); err != nil {
			return fmt.Errorf("store: put setting: %w", err)
		}
		return nil
	})
}

// ── Certificates ──

// ListCerts returns every stored certificate ordered by name.
func (p *PG) ListCerts(ctx context.Context) ([]CertRecord, error) {
	// key_pem is excluded from listing on purpose.
	rows, err := p.pool.Query(ctx, `
		SELECT name, type, subject, issuer, not_after, cert_pem, created_at
		FROM certificates ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list certs: %w", err)
	}
	defer rows.Close()
	var out []CertRecord
	for rows.Next() {
		var c CertRecord
		if err := rows.Scan(&c.Name, &c.Type, &c.Subject, &c.Issuer, &c.NotAfter, &c.CertPEM, &c.CreatedAt); err != nil {
			return nil, fmt.Errorf("store: scan cert: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// UpsertCert stores one certificate.
func (p *PG) UpsertCert(ctx context.Context, c CertRecord) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// A concurrent external registration may be creating the inventory
		// row. Inspect its asset ownership after its transaction finishes.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "certificate-inventory:"+c.Name); err != nil {
			return err
		}
		if err := checkObjectWrite(ctx, tx, "certificates", "name", c.Name); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `
		INSERT INTO certificates (name, type, subject, issuer, not_after, cert_pem, key_pem, created_at)
		SELECT $1,$2,$3,$4,$5,$6,$7,now()
        WHERE $8::text='' OR EXISTS(SELECT FROM certificates WHERE name=$8 AND btrim(cert_pem,E' \t\r\n')=btrim($9,E' \t\r\n') FOR SHARE)
        ON CONFLICT (name) DO UPDATE SET
			type = $2, subject = $3, issuer = $4, not_after = $5, cert_pem = $6, key_pem = $7
            WHERE NOT EXISTS(SELECT FROM https_certificate_assets WHERE inventory_name=certificates.name)`,
			c.Name, c.Type, c.Subject, c.Issuer, c.NotAfter, c.CertPEM, c.KeyPEM, c.SigningCA, c.SigningCert)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrEnrollmentConflict
		}
		if err != nil {
			return fmt.Errorf("store: upsert cert: %w", err)
		}
		return nil
	})
}

// UpsertNodeCertificate stores only the public leaf issued for a node.
func (p *PG) UpsertNodeCertificate(ctx context.Context, c CertRecord) error {
	tag, err := p.pool.Exec(ctx, `
		INSERT INTO certificates (name, type, subject, issuer, not_after, cert_pem)
		SELECT $1,'node',$2,$3,$4,$5 WHERE $6::text='' OR EXISTS(SELECT FROM certificates WHERE name=$6 AND btrim(cert_pem,E' \t\r\n')=btrim($7,E' \t\r\n') FOR SHARE)
		ON CONFLICT (name) DO UPDATE SET
			subject = $2, issuer = $3, not_after = $4, cert_pem = $5, key_pem = ''
		WHERE certificates.type = 'node'`,
		c.Name, c.Subject, c.Issuer, c.NotAfter, c.CertPEM, c.SigningCA, c.SigningCert)
	if err == nil && tag.RowsAffected() == 0 {
		return fmt.Errorf("store: node certificate name is in use")
	}
	return err
}

// DeleteCert removes one certificate.
func (p *PG) DeleteCert(ctx context.Context, name string) error {
	return p.DeleteCertificateIfMatch(ctx, name, "")
}

// ── Groups ──

// ListGroups returns the groups of one flavor.
func (p *PG) ListGroups(ctx context.Context, kind string) ([]GroupRecord, error) {
	table, err := groupTable(kind)
	if err != nil {
		return nil, err
	}
	query := "SELECT name, parent, description FROM " + table + " ORDER BY name"
	if kind == "user" {
		query = `SELECT g.name,g.parent,g.description,g.tz,
		  COALESCE(jsonb_agg(jsonb_build_object('source',a.source,'dn',a.dn) ORDER BY a.source,a.dn)
		      FILTER (WHERE a.source IS NOT NULL),'[]'::jsonb)
		  FROM user_groups g LEFT JOIN (` + adLinksSQL + `) a ON a.target=g.name GROUP BY g.name ORDER BY g.name`
	}
	rows, err := p.pool.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("store: list groups: %w", err)
	}
	defer rows.Close()
	var out []GroupRecord
	for rows.Next() {
		var g GroupRecord
		dest := []any{&g.Name, &g.Parent, &g.Description}
		if kind == "user" {
			dest = append(dest, &g.TZ, &g.ADGroups)
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, fmt.Errorf("store: scan group: %w", err)
		}
		for i := range g.ADGroups {
			link := &g.ADGroups[i]
			if entry, ok := identity.ADGroupFromDN(link.DN); ok {
				link.DirectoryGroup = entry
			}
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

var ErrGroupParent = errors.New("Choose an existing parent in the same group list.")
var ErrGroupCycle = errors.New("A group cannot be placed under itself or a circular hierarchy.")
var ErrGroupChildren = errors.New("Move the child groups before deleting this group.")

// Serialize changes to each hierarchy, including legacy unconditional writes.
// User groups also participate in the shared configuration generation.
func (p *PG) changeGroup(ctx context.Context, kind, log string, change func(pgx.Tx, string) error) error {
	table, err := groupTable(kind)
	if err != nil {
		return err
	}
	fn := func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "LOCK TABLE "+table+" IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
		return change(tx, table)
	}
	if kind == "user" || kind == "endpoint" {
		return p.withWrite(ctx, log, fn)
	}
	return pgx.BeginFunc(ctx, p.pool, fn)
}

func validateGroupParent(ctx context.Context, tx pgx.Tx, table string, g GroupRecord) error {
	if g.Parent == "" {
		return nil
	}
	var unchanged bool
	if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM "+table+" WHERE name=$1 AND parent=$2)", g.Name, g.Parent).Scan(&unchanged); err != nil {
		return err
	}
	// Older imports can contain orphaned links. Allow unrelated edits.
	if unchanged {
		return nil
	}
	var cycle, root bool
	err := tx.QueryRow(ctx, `WITH RECURSIVE ancestors(name,parent) AS (
		SELECT name,parent FROM `+table+` WHERE name=$1
		UNION
		SELECT g.name,g.parent FROM `+table+` g JOIN ancestors a ON g.name=a.parent WHERE a.parent<>''
	)
	SELECT $1=$2 OR EXISTS(SELECT FROM ancestors WHERE name=$2)
		OR (EXISTS(SELECT FROM ancestors) AND NOT EXISTS(SELECT FROM ancestors a
			WHERE a.parent='' OR NOT EXISTS(SELECT FROM `+table+` g WHERE g.name=a.parent))),
		EXISTS(SELECT FROM ancestors WHERE parent='')`, g.Parent, g.Name).Scan(&cycle, &root)
	if err != nil {
		return err
	}
	if cycle {
		return ErrGroupCycle
	}
	if !root {
		return ErrGroupParent
	}
	return nil
}

func (p *PG) UpsertGroup(ctx context.Context, kind string, g GroupRecord) error {
	return p.changeGroup(ctx, kind, kind+" group upsert: "+g.Name, func(tx pgx.Tx, table string) error {
		if err := checkObjectWrite(ctx, tx, table, "name", g.Name); err != nil {
			return err
		}
		if err := validateGroupParent(ctx, tx, table, g); err != nil {
			return err
		}
		if kind != "user" {
			_, err := tx.Exec(ctx, `INSERT INTO `+table+` (name,parent,description) VALUES($1,$2,$3)
				ON CONFLICT(name) DO UPDATE SET parent=$2,description=$3`, g.Name, g.Parent, g.Description)
			return err
		}
		stmt := `INSERT INTO user_groups (name,parent,description,tz) VALUES ($1,$2,$3,$4)
			ON CONFLICT (name) DO UPDATE SET parent=$2,description=$3,tz=$4`
		if g.CreateOnly {
			stmt = `INSERT INTO user_groups(name,parent,description,tz) VALUES($1,$2,$3,$4) ON CONFLICT(name) DO NOTHING`
		} else if g.UpdateOnly {
			stmt = `UPDATE user_groups SET parent=$2,description=$3,tz=$4 WHERE name=$1`
		}
		tag, err := tx.Exec(ctx, stmt, g.Name, g.Parent, g.Description, g.TZ)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			if g.CreateOnly {
				return ErrGroupExists
			}
			return ErrNotFound
		}
		return applyADGroupChanges(ctx, tx, g.Name, g.ADChanges)
	})
}

// The configuration write lock covers the entire group edit. Only changed
// memberships are merged, preserving other targets, OU rules and source settings.
func applyADGroupChanges(ctx context.Context, tx pgx.Tx, group string, changes []ADGroupChange) error {
	bySource := map[string][]ADGroupChange{}
	for _, change := range changes {
		bySource[change.Source] = append(bySource[change.Source], change)
	}
	for source, edits := range bySource {
		var mapping map[string][]string
		err := tx.QueryRow(ctx, `SELECT group_map FROM identity_sources WHERE name=$1 AND type='ad' FOR UPDATE`, source).Scan(&mapping)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if mapping == nil {
			mapping = map[string][]string{}
		}
		for _, edit := range edits {
			members := mapping[edit.DN]
			if edit.Linked {
				if !slices.Contains(members, group) {
					mapping[edit.DN] = append(members, group)
				}
			} else {
				members = slices.DeleteFunc(members, func(name string) bool { return name == group })
				if len(members) == 0 {
					delete(mapping, edit.DN)
				} else {
					mapping[edit.DN] = members
				}
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE identity_sources SET group_map=$2 WHERE name=$1`, source, mapping); err != nil {
			return err
		}
	}
	return nil
}

// DeleteGroup removes one group of the given flavor.
func (p *PG) DeleteGroup(ctx context.Context, kind, name string) error {
	return p.changeGroup(ctx, kind, kind+" group delete: "+name, func(tx pgx.Tx, table string) error {
		var exists, children bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM "+table+" WHERE name=$1), EXISTS(SELECT FROM "+table+" WHERE parent=$1 AND name<>$1)", name).Scan(&exists, &children); err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		if children {
			return ErrGroupChildren
		}
		if kind == "endpoint" {
			if err := checkEndpointPolicyGroupDeletion(ctx, tx, name); err != nil {
				return err
			}
			err := checkSponsorReference(ctx, tx, func(p model.PortalSettings) bool {
				for _, access := range p.DeviceAccess {
					if access.EndpointGroup == name {
						return true
					}
				}
				return false
			})
			if errors.Is(err, ErrPortalSponsorInUse) {
				return ErrPortalEndpointGroupUsed
			}
			if err != nil {
				return err
			}
		}
		if kind == "user" {
			if err := checkSponsorDeletion(ctx, tx, name, true); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT source,dn FROM (`+adLinksSQL+`) links WHERE target=$1`, name)
			if err != nil {
				return err
			}
			changes, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (ADGroupChange, error) {
				var change ADGroupChange
				err := row.Scan(&change.Source, &change.DN)
				return change, err
			})
			if err != nil {
				return err
			}
			if err = applyADGroupChanges(ctx, tx, name, changes); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE name=$1", name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ── Log targets ──

// ListLogTargets returns every external log destination.
func (p *PG) ListLogTargets(ctx context.Context) ([]LogTargetRecord, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT name, type, host, port, transport, severity, enabled
		FROM log_targets ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list log targets: %w", err)
	}
	defer rows.Close()
	var out []LogTargetRecord
	for rows.Next() {
		var t LogTargetRecord
		if err := rows.Scan(&t.Name, &t.Type, &t.Host, &t.Port, &t.Transport, &t.Severity, &t.Enabled); err != nil {
			return nil, fmt.Errorf("store: scan log target: %w", err)
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpsertLogTarget stores one log destination.
func (p *PG) UpsertLogTarget(ctx context.Context, t LogTargetRecord) error {
	_, err := p.execObjectWrite(ctx, "log_targets", "name", t.Name, `
		INSERT INTO log_targets (name, type, host, port, transport, severity, enabled)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (name) DO UPDATE SET
			type = $2, host = $3, port = $4, transport = $5, severity = $6, enabled = $7`,
		t.Name, t.Type, t.Host, t.Port, t.Transport, t.Severity, t.Enabled)
	if err != nil {
		return fmt.Errorf("store: upsert log target: %w", err)
	}
	return nil
}

// DeleteLogTarget removes one log destination.
func (p *PG) DeleteLogTarget(ctx context.Context, name string) error {
	tag, err := p.pool.Exec(ctx, `DELETE FROM log_targets WHERE name = $1`, name)
	if err != nil {
		return fmt.Errorf("store: delete log target: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ── Identity sequences ──

// ListIdentitySequences returns every ordered lookup list.
func (p *PG) ListIdentitySequences(ctx context.Context) ([]model.IdentitySequence, error) {
	rows, err := p.pool.Query(ctx, `SELECT name, description, sources FROM identity_sequences ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("store: list identity sequences: %w", err)
	}
	defer rows.Close()
	var out []model.IdentitySequence
	for rows.Next() {
		var s model.IdentitySequence
		if err := rows.Scan(&s.Name, &s.Description, &s.Sources); err != nil {
			return nil, fmt.Errorf("store: scan identity sequence: %w", err)
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

var ErrSourceOrderChanged = errors.New("Configuration changed. Review the current authentication order and try again.")
var ErrSourceOrderInput = errors.New("Choose existing identity sources once each.")
var ErrDefaultSequence = errors.New("Select an existing identity sequence.")
var ErrActiveSequence = errors.New("Select another default identity sequence before deletion.")
var ErrSourceReferenced = errors.New("Remove this source from identity sequences and site authentication chains before deletion.")

func validateSequence(ctx context.Context, tx pgx.Tx, sources []string) error {
	if len(sources) == 0 {
		return ErrSourceOrderInput
	}
	var valid bool
	err := tx.QueryRow(ctx, `SELECT count(*) = count(DISTINCT src) AND
		bool_and(src = 'local' OR EXISTS (SELECT FROM identity_sources WHERE name = src))
		FROM unnest($1::text[]) AS names(src)`, sources).Scan(&valid)
	if err != nil {
		return err
	}
	if !valid {
		return ErrSourceOrderInput
	}
	return nil
}

func checkIdentityVersion(ctx context.Context, tx pgx.Tx, expected int64) error {
	var current int64
	if err := tx.QueryRow(ctx, "SELECT COALESCE(MAX(version), 0) FROM config_versions").Scan(&current); err != nil {
		return err
	}
	if current != expected {
		return ErrSourceOrderChanged
	}
	return nil
}

// SetIdentityOrder changes the currently effective sequence and activates it in
// one configuration generation. Preserve its description and all other identity settings.
func (p *PG) SetIdentityOrder(ctx context.Context, expected int64, selected string, sources []string) (string, error) {
	var name string
	err := p.withWrite(ctx, "global authentication order", func(tx pgx.Tx) error {
		if err := checkIdentityVersion(ctx, tx, expected); err != nil {
			return err
		}
		if selected != "" {
			name = selected
			err := tx.QueryRow(ctx, "SELECT sources FROM identity_sequences WHERE name=$1", name).Scan(&sources)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if err := validateSequence(ctx, tx, sources); err != nil {
				return err
			}
		} else {
			if err := validateSequence(ctx, tx, sources); err != nil {
				return err
			}
			err := tx.QueryRow(ctx, `SELECT name FROM identity_sequences
			ORDER BY (name = (SELECT value->>'default_sequence' FROM settings WHERE section='identity')) DESC NULLS LAST, name LIMIT 1`).Scan(&name)
			if errors.Is(err, pgx.ErrNoRows) {
				name = "default"
			} else if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO identity_sequences(name,sources) VALUES($1,$2)
			ON CONFLICT(name) DO UPDATE SET sources=excluded.sources`, name, sources); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO settings(section,value,updated_at)
			VALUES('identity',jsonb_build_object('default_sequence',$1::text),now())
			ON CONFLICT(section) DO UPDATE SET value=settings.value || excluded.value, updated_at=now()`, name)
		return err
	})
	return name, err
}

// UpsertIdentitySequence stores one ordered lookup list. It is what the
// engines authenticate against, so it advances the configuration version:
// without that a new active sequence was not applied until something else
// changed.
func (p *PG) UpsertIdentitySequence(ctx context.Context, s model.IdentitySequence) error {
	return p.SaveIdentitySequence(ctx, s, nil)
}

func (p *PG) SaveIdentitySequence(ctx context.Context, s model.IdentitySequence, expected *int64) error {
	return p.withWrite(ctx, "identity sequence upsert: "+s.Name, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "identity_sequences", "name", s.Name); err != nil {
			return err
		}
		if expected != nil {
			if err := checkIdentityVersion(ctx, tx, *expected); err != nil {
				return err
			}
		}
		if err := validateSequence(ctx, tx, s.Sources); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO identity_sequences (name, description, sources)
			VALUES ($1, $2, $3)
			ON CONFLICT (name) DO UPDATE SET description = $2, sources = $3`,
			s.Name, s.Description, s.Sources); err != nil {
			return fmt.Errorf("store: upsert identity sequence: %w", err)
		}
		return nil
	})
}

// DeleteIdentitySequence removes one ordered lookup list; ErrNotFound when
// there is none by that name.
func (p *PG) DeleteIdentitySequence(ctx context.Context, name string) error {
	return p.withWrite(ctx, "identity sequence delete: "+name, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM settings JOIN identity_sequences ON name=$1
			WHERE section='identity' AND value->>'default_sequence'=$1)`, name).Scan(&active); err != nil {
			return err
		}
		if active {
			return ErrActiveSequence
		}
		tag, err := tx.Exec(ctx, `DELETE FROM identity_sequences WHERE name = $1`, name)
		if err != nil {
			return fmt.Errorf("store: delete identity sequence: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// DeviceAuth is the authentication-derived state of one NAS address.
type DeviceAuth struct {
	NASIP     string    `json:"nas_ip"`
	LastTS    time.Time `json:"last_ts"`
	LastValid bool      `json:"last_valid"`
	Count24h  int       `json:"count_24h"`
}

// LookupDeviceAuth aggregates per-NAS authentication state: newest event,
// whether it succeeded, and the 24h event volume.
func (p *PG) LookupDeviceAuth(ctx context.Context) (map[string]DeviceAuth, error) {
	out := map[string]DeviceAuth{}
	// Newest event per NAS (last_ok derives from its result).
	rows, err := p.pool.Query(ctx, `
		SELECT DISTINCT ON (nas_ip) nas_ip, ts, result = 'success'
		FROM authn_logs WHERE nas_ip <> ''
		ORDER BY nas_ip, ts DESC`)
	if err != nil {
		return nil, fmt.Errorf("store: device auth agg: %w", err)
	}
	for rows.Next() {
		var a DeviceAuth
		if err := rows.Scan(&a.NASIP, &a.LastTS, &a.LastValid); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: device auth row: %w", err)
		}
		out[a.NASIP] = a
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, fmt.Errorf("store: device auth agg: %w", rows.Err())
	}
	// 24h volume per NAS.
	rows, err = p.pool.Query(ctx, `
		SELECT nas_ip, count(*)
		FROM authn_logs
		WHERE nas_ip <> '' AND ts > now() - interval '24 hours'
		GROUP BY nas_ip`)
	if err != nil {
		return nil, fmt.Errorf("store: device auth agg 24h: %w", err)
	}
	for rows.Next() {
		var ip string
		var n int
		if err := rows.Scan(&ip, &n); err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: device auth 24h row: %w", err)
		}
		if a, ok := out[ip]; ok {
			a.Count24h = n
			out[ip] = a
		}
	}
	rows.Close()
	return out, rows.Err()
}

// PolicyHit counts authentications attributed to one policy (the auth
// daemons record the matched policy name in the reason column).
type PolicyHit struct {
	Policy string `json:"policy"`
	Count  int    `json:"count"`
}

// LookupPolicyHits aggregates successful authentications per policy name.
func (p *PG) LookupPolicyHits(ctx context.Context, hours int) ([]PolicyHit, error) {
	// A policy "hit" is a granted exec session (one per login), read
	// from the authorization log. TACACS policies carry the name here;
	// RADIUS ones come from the authn log's reason column.
	rows, err := p.pool.Query(ctx, `
		SELECT policy, count(*) FROM authz_logs
		WHERE kind = 'exec' AND result = 'permit' AND policy <> ''
			AND ts > now() - ($1 || ' hours')::interval
		GROUP BY policy
		UNION ALL
		SELECT reason, count(*) FROM authn_logs
		WHERE protocol = 'radius' AND result = 'success' AND reason <> ''
			AND reason NOT IN ('mfa', 'password', 'dot1x', 'pap', 'mschap')
			AND ts > now() - ($1 || ' hours')::interval
		GROUP BY reason
		ORDER BY 2 DESC`, fmt.Sprint(hours))
	if err != nil {
		return nil, fmt.Errorf("store: policy hits: %w", err)
	}
	defer rows.Close()
	var out []PolicyHit
	for rows.Next() {
		var h PolicyHit
		if err := rows.Scan(&h.Policy, &h.Count); err != nil {
			return nil, fmt.Errorf("store: policy hit row: %w", err)
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// PolicySiteHit counts recorded authorization decisions at one reporting site.
type PolicySiteHit struct {
	Policy string `json:"policy"`
	Site   string `json:"site"`
	Count  int    `json:"count"`
}

func (p *PG) PolicyActivity(ctx context.Context) ([]PolicySiteHit, error) {
	rows, err := p.pool.Query(ctx, `SELECT policy, site, count(*) FROM authz_logs
		WHERE policy <> '' AND ts >= now() - interval '24 hours'
		GROUP BY policy, site`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[PolicySiteHit])
}

// NasFailRate is one NAS's 24h authentication failure ratio.
type NasFailRate struct {
	ObservedAt time.Time

	NASIP string  `json:"nas_ip"`
	Total int     `json:"total"`
	Fails int     `json:"fails"`
	Rate  float64 `json:"rate"`
}

// LookupNasFailRates returns per-NAS 24h failure ratios (>= 5 events).
// The platform's own test logins are not failures of the device's users,
// and are left out.
func (p *PG) LookupNasFailRates(ctx context.Context) ([]NasFailRate, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT nas_ip, count(*), count(*) FILTER (WHERE result <> 'success'), observed_at
		FROM authn_logs CROSS JOIN (SELECT date_trunc('milliseconds', now()) AS observed_at) observation
		WHERE nas_ip <> '' AND username <> $1 AND ts >= observed_at - interval '24 hours' AND ts < observed_at
		GROUP BY nas_ip, observed_at HAVING count(*) >= 5`, model.ProbeUser)
	if err != nil {
		return nil, fmt.Errorf("store: nas fail rates: %w", err)
	}
	defer rows.Close()
	var out []NasFailRate
	for rows.Next() {
		var n NasFailRate
		if err := rows.Scan(&n.NASIP, &n.Total, &n.Fails, &n.ObservedAt); err != nil {
			return nil, fmt.Errorf("store: nas fail row: %w", err)
		}
		n.Rate = float64(n.Fails) / float64(n.Total)
		out = append(out, n)
	}
	return out, rows.Err()
}

// GetCertKey returns one certificate's PEM pair (the CA private key for
// signing); ErrNotFound when the name does not exist.
func (p *PG) GetCertKey(ctx context.Context, name string) (certPEM, keyPEM string, err error) {
	err = p.pool.QueryRow(ctx,
		`SELECT cert_pem, key_pem FROM certificates WHERE name = $1`, name).
		Scan(&certPEM, &keyPEM)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", fmt.Errorf("store: get cert key: %w", err)
	}
	return certPEM, keyPEM, nil
}
