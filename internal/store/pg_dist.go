package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"halocta/internal/model"
	"halocta/internal/spool"
)

// Sites and nodes of the distributed deployment, and the ingest of the
// events site nodes forward (docs/design-distributed.md).

// copier is the bulk insert a pool and a transaction both offer.
type copier interface {
	CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error)
}

// The copy helpers store one kind of event each. An event that names no
// site is filed under `site` — what a single node passes as "" and the
// ingest passes as the forwarding node's site.
func copyAcct(ctx context.Context, c copier, site string, events []model.AcctEvent) error {
	if len(events) == 0 {
		return nil
	}
	rows := make([][]any, len(events))
	for i, ev := range events {
		args := ev.Args
		if args == nil {
			args = []string{} // nil would arrive as NULL and break NOT NULL
		}
		rows[i] = []any{
			ev.Time, ev.Node, ev.Protocol, ev.NAS, int64(ev.Session), ev.Kind,
			ev.Username, ev.Port, ev.RemAddr, ev.Cmd, args, orName(ev.Site, site),
		}
	}
	if _, err := c.CopyFrom(ctx,
		pgx.Identifier{"acct_tacacs"},
		[]string{"ts", "node_id", "protocol", "nas_ip", "session_id", "kind",
			"username", "port", "rem_addr", "cmd", "args", "site"},
		pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("store: acct copy: %w", err)
	}
	return nil
}

func copyAuthn(ctx context.Context, c copier, site string, events []model.AuthEvent) error {
	if len(events) == 0 {
		return nil
	}
	rows := make([][]any, len(events))
	for i, e := range events {
		rows[i] = []any{e.Time, e.Node, e.Protocol, e.Username, e.NASIP,
			e.Port, e.RemAddr, e.Method, e.Result, e.Reason, orName(e.Site, site), e.Source,
			e.KeyUsed, e.Server, e.Endpoint}
	}
	if _, err := c.CopyFrom(ctx,
		pgx.Identifier{"authn_logs"},
		[]string{"ts", "node_id", "protocol", "username", "nas_ip", "port",
			"rem_addr", "method", "result", "reason", "site", "source", "key_used", "server", "endpoint_info"},
		pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("store: authn copy: %w", err)
	}
	return nil
}

func copyAuthz(ctx context.Context, c copier, site string, events []model.AuthzEvent) error {
	if len(events) == 0 {
		return nil
	}
	rows := make([][]any, len(events))
	for i, e := range events {
		rows[i] = []any{e.Time, e.Node, e.Protocol, e.Username, e.NASIP, e.Device,
			e.Port, e.RemAddr, e.Kind, e.Cmd, e.Result, e.Reason, e.Policy, e.Detail, orName(e.Site, site)}
	}
	if _, err := c.CopyFrom(ctx,
		pgx.Identifier{"authz_logs"},
		[]string{"ts", "node_id", "protocol", "username", "nas_ip", "device",
			"port", "rem_addr", "kind", "cmd", "result", "reason", "policy", "detail", "site"},
		pgx.CopyFromRows(rows)); err != nil {
		return fmt.Errorf("store: authz copy: %w", err)
	}
	return nil
}

func orName(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ── sites ──

var ErrManagementSiteChanged = errors.New("management site changed")

func (p *PG) ManagementSite(ctx context.Context) (string, error) {
	var site string
	err := p.pool.QueryRow(ctx, `SELECT COALESCE(site, '') FROM management_node_placement WHERE singleton`).Scan(&site)
	return site, err
}

func (p *PG) SetManagementSite(ctx context.Context, site, expected string) error {
	result, err := p.pool.Exec(ctx, `UPDATE management_node_placement SET site = NULLIF($1, '')
        WHERE singleton AND COALESCE(site, '') IN ($1, $2)`, site, expected)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "local_host_placement" {
		return ErrHostPlacement
	}
	if errors.As(err, &pgErr) && pgErr.ConstraintName == "sso_placement_in_use" {
		return ErrSSOPlacementInUse
	}
	if errors.As(err, &pgErr) && pgErr.Code == "23503" {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if result.RowsAffected() == 0 {
		return ErrManagementSiteChanged
	}
	return nil
}

// Site is one location with its own authentication nodes. Settings is
// reserved for what a site will configure itself (its identity-source
// chain).
type Site struct {
	Name           string          `json:"name"`
	Description    string          `json:"description"`
	Settings       json.RawMessage `json:"settings"`
	Global         bool            `json:"global,omitempty"`
	PreviousNames  []string        `json:"previous_names,omitempty"`
	DedicatedNodes int             `json:"-"`
}

func (p *PG) ListSites(ctx context.Context) ([]Site, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT s.name, s.description, s.settings, g.site IS NOT NULL, s.previous_names,
          CASE WHEN g.site IS NOT NULL THEN (SELECT count(*) FROM sso_node_roles WHERE starts_with(target,'sso/') AND NOT on_management_host) ELSE 0 END
          FROM sites s LEFT JOIN deployment_global_site g ON g.site=s.name ORDER BY (g.site IS NOT NULL) DESC, s.name`)
	if err != nil {
		return nil, fmt.Errorf("store: list sites: %w", err)
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var s Site
		if err := rows.Scan(&s.Name, &s.Description, &s.Settings, &s.Global, &s.PreviousNames, &s.DedicatedNodes); err != nil {
			return nil, fmt.Errorf("store: site row: %w", err)
		}
		out = append(out, normalizeSite(s))
	}
	return out, rows.Err()
}

// normalizeSite gives a site without settings an empty object, so it is
// always the same shape on the wire.
func normalizeSite(s Site) Site {
	if len(s.Settings) == 0 {
		s.Settings = json.RawMessage("{}")
	}
	return s
}

// UpsertSite stores one site as given — settings included: what a save
// leaves out is decided by whoever calls, not here. A site is configuration
// (its settings reach the engine), so the write advances the configuration
// version.
func (p *PG) UpsertSite(ctx context.Context, s Site) error {
	s = normalizeSite(s)
	return p.withWrite(ctx, "site upsert: "+s.Name, func(tx pgx.Tx) error {
		if err := checkObjectWrite(ctx, tx, "sites", "name", s.Name); err != nil {
			return err
		}
		var settings struct {
			Identity model.SiteIdentity `json:"identity"`
		}
		if err := json.Unmarshal(s.Settings, &settings); err != nil {
			return err
		}
		if len(settings.Identity.Chain) > 0 {
			if err := validateSequence(ctx, tx, settings.Identity.Chain); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO sites (name, description, settings) VALUES ($1, $2, $3::jsonb)
			ON CONFLICT (name) DO UPDATE SET description = $2, settings = $3::jsonb`,
			s.Name, s.Description, s.Settings); err != nil {
			return fmt.Errorf("store: upsert site: %w", err)
		}
		return nil
	})
}

// DeleteSite removes a site and, with it, its nodes; ErrNotFound when
// there is no such site. Like creating or changing one, it is a
// configuration change and advances the version.
func (p *PG) DeleteSite(ctx context.Context, name string) error {
	return p.withWrite(ctx, "site delete: "+name, func(tx pgx.Tx) error {
		if err := canDeleteDHCPSite(ctx, tx, name); err != nil {
			return err
		}
		if err := checkAPReference(ctx, tx, "site", name); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM sites WHERE name = $1`, name)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.ConstraintName == "deployment_global_site_site_fkey" {
				return ErrGlobalSiteProtected
			}
			if deviceSiteReference(err) {
				return ErrSiteHasDevices
			}
			return fmt.Errorf("store: delete site: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ── nodes ──

// Node is one authentication machine. It carries no credential: the
// hashes of its tokens stay in the store.
type Node struct {
	ID              string
	Name            string
	Site            string
	Services        []string
	ServiceRevision int64
	Version         string
	ConfigVersion   int64
	LastSeen        *time.Time
	Status          json.RawMessage
	Disabled        bool
	// Enrolled once the node has traded its enrollment token for a node
	// token; Pending while that token is still waiting to be used.
	Enrolled bool
	Pending  bool
}

func scanNode(row pgx.Row) (Node, error) {
	var n Node
	err := row.Scan(&n.ID, &n.Name, &n.Site, &n.Services, &n.ServiceRevision, &n.Version, &n.ConfigVersion,
		&n.LastSeen, &n.Status, &n.Disabled, &n.Enrolled, &n.Pending)
	if errors.Is(err, pgx.ErrNoRows) {
		return Node{}, ErrNotFound
	}
	if err != nil {
		return Node{}, fmt.Errorf("store: node row: %w", err)
	}
	return n, nil
}

const nodeColumns = `id, name, site, services, service_revision, version, config_version, last_seen, status - 'dhcp_leases', disabled,
	(token_hash <> '') AS enrolled, (enroll_hash <> '') AS pending`

func (p *PG) CreateNode(ctx context.Context, n Node, enrollHash string, enrollExpires time.Time) error {
	registerSSO := slices.Contains(n.Services, "sso")
	protocols := make([]string, 0, len(n.Services))
	for _, service := range n.Services {
		if service != "sso" {
			protocols = append(protocols, service)
		}
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if err := permitNewNode(ctx, tx); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO nodes(id,name,site,enroll_hash,enroll_expires,services)
            VALUES ($1,$2,$3,$4,$5,$6)`, n.ID, n.Name, n.Site, enrollHash, enrollExpires, protocols)
		if err != nil {
			return fmt.Errorf("store: create node: %w", err)
		}
		if registerSSO {
			return enableSSORole(ctx, tx, "site/"+n.ID, n.ID)
		}
		return nil
	})
}

func (p *PG) ListNodes(ctx context.Context) ([]Node, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+nodeColumns+` FROM nodes ORDER BY site, id`)
	if err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", err)
	}
	defer rows.Close()
	var out []Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (p *PG) DeleteNode(ctx context.Context, id string) error {
	if _, err := p.pool.Exec(ctx, `DELETE FROM site_dhcp_retirements WHERE node=$1 AND acknowledged_at+lease_seconds*interval '1 second'<=now()`, id); err != nil {
		return err
	}
	tag, err := p.pool.Exec(ctx, `DELETE FROM nodes WHERE id = $1`, id)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && (pgErr.ConstraintName == "site_dhcp_networks_primary_node_fkey" || pgErr.ConstraintName == "site_dhcp_networks_standby_node_fkey" || pgErr.ConstraintName == "site_dhcp_retirements_node_fkey") {
			return ErrDHCPAssigned
		}
		if errors.As(err, &pgErr) && pgErr.ConstraintName == "management_host_agent_node_fkey" {
			return ErrHostPlacement
		}
		return fmt.Errorf("store: delete node: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetNodeDisabled revokes (true) or restores (false) a node's access to
// the management interfaces.
func (p *PG) SetNodeDisabled(ctx context.Context, id string, disabled bool) error {
	tag, err := p.pool.Exec(ctx, `UPDATE nodes SET disabled = $2 WHERE id = $1`, id, disabled)
	if err != nil {
		return fmt.Errorf("store: disable node: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// NodeByEnroll finds the node a pending enrollment token belongs to; the
// token must still be pending and unexpired. ErrNotFound otherwise.
func (p *PG) NodeByEnroll(ctx context.Context, enrollHash string) (Node, error) {
	n, err := scanNode(p.pool.QueryRow(ctx, `
		SELECT `+nodeColumns+` FROM nodes
		WHERE enroll_hash = $1 AND NOT disabled
			AND (enroll_expires IS NULL OR enroll_expires > now())`, enrollHash))
	if errors.Is(err, ErrNotFound) {
		return Node{}, ErrNotFound
	}
	return n, err
}

// NodeByToken finds the node a node token belongs to, unless it is
// revoked. ErrNotFound otherwise — the caller does not learn which.
func (p *PG) NodeByToken(ctx context.Context, tokenHash string) (Node, error) {
	n, err := scanNode(p.pool.QueryRow(ctx, `
		SELECT `+nodeColumns+` FROM nodes
		WHERE token_hash = $1 AND token_hash <> '' AND NOT disabled`, tokenHash))
	if errors.Is(err, ErrNotFound) {
		return Node{}, ErrNotFound
	}
	return n, err
}

// EnrollNode turns a pending enrollment into a node token. It is one
// transaction and re-checks the enrollment token, so a token used twice
// fails the second time.
func (p *PG) EnrollNode(ctx context.Context, id, enrollHash, tokenHash string, services []string, version string) error {
	if services == nil {
		services = []string{}
	}
	return p.withWrite(ctx, "node enroll: "+id, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			UPDATE nodes
			SET token_hash = $3, enroll_hash = '', enroll_expires = NULL,
			    services = $4, version = $5, last_seen = now()
			WHERE id = $1 AND enroll_hash = $2 AND NOT disabled`,
			id, enrollHash, tokenHash, services, version)
		if err != nil {
			return fmt.Errorf("store: enroll node: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// NodeStatus is what a node reports in its heartbeat.
type NodeStatus struct {
	DHCPLeases                 *model.DHCPLeaseSnapshot      `json:"dhcp_leases,omitempty"`
	NetworkInterfaces          *[]model.NodeNetworkInterface `json:"network_interfaces,omitempty"`
	NetworkInterfacesTruncated bool                          `json:"network_interfaces_truncated,omitempty"`
	ConfigVersion              int64                         `json:"config_version"`
	SnapshotAge                int64                         `json:"snapshot_age_s"` // seconds since the snapshot was issued; -1 when none
	Version                    string                        `json:"version"`
	Services                   []string                      `json:"services,omitempty"`
	Queue                      map[string]int                `json:"queue,omitempty"` // events waiting, per kind
	DiskUsed                   int                           `json:"disk_used_pct"`
	// ServiceStatus is how each protocol service of the node said it was
	// doing, by service; absent from an agent that did not ask.
	ServiceStatus map[string]ServiceStatus `json:"service_status,omitempty"`
	Details       map[string]any           `json:"details,omitempty"`
}

// ServiceStatus is a protocol service as a node's agent reports it.
type ServiceStatus struct {
	Portal            *model.PortalRuntime                     `json:"portal,omitempty"`
	SubnetOptions     bool                                     `json:"subnet_options,omitempty"`
	HA                *model.DHCPHAHealth                      `json:"ha,omitempty"`
	State             string                                   `json:"state,omitempty"`
	Revision          int64                                    `json:"revision,omitempty"`
	DesiredRevision   int64                                    `json:"desired_revision,omitempty"`
	Networks          int                                      `json:"networks,omitempty"`
	Error             string                                   `json:"error,omitempty"`
	AccountingForward map[string]model.AccountingForwardStatus `json:"accounting_forward,omitempty"`
	MFAVersion        int64                                    `json:"mfa_version,omitempty"`
	// Reporting: it answered the last time the agent asked.
	Reporting    bool           `json:"reporting"`
	ReportedSAgo int64          `json:"reported_s_ago"`
	Sources      []SourceHealth `json:"sources,omitempty"` // as the service sees them
}

// SourceHealth is how one identity source is doing at a node.
type SourceHealth struct {
	Name     string    `json:"name"`
	State    string    `json:"state"` // ok | down | probing | unknown
	Failures int       `json:"consecutive_failures"`
	LastOK   time.Time `json:"last_success"`
}

// NodeHeartbeat records a node's report. It is not a configuration
// change: nothing the engine reads is written here.
func (p *PG) NodeHeartbeat(ctx context.Context, id string, st NodeStatus) error {
	if !st.DHCPLeases.Index(time.Now()) {
		st.DHCPLeases = nil
	}
	status, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("store: node status: %w", err)
	}
	dhcp := st.ServiceStatus["dhcp"]
	success := dhcp.Reporting && (dhcp.State == "running" || dhcp.State == "disabled") && dhcp.Revision > 0
	tag, err := p.pool.Exec(ctx, `
		WITH ack AS (UPDATE site_dhcp_retirements f SET acknowledged_at=now()
			FROM sites s JOIN nodes n ON n.site=s.name WHERE $5 AND n.id=$1 AND NOT n.disabled AND f.node=n.id AND s.name=f.site AND f.acknowledged_at IS NULL
			AND f.revision <= $6 AND $6 <= s.dhcp_revision)
		UPDATE nodes SET last_seen = now(), config_version = $2, version = $3, status = $4
		WHERE id = $1 AND NOT disabled`, id, st.ConfigVersion, st.Version, status, success, dhcp.Revision)
	if err != nil {
		return fmt.Errorf("store: node heartbeat: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ResyncNodeEvents tells the management node to expect a node's next event
// of a kind to carry sequence number `next`. It is what an administrator
// does when a node reports a gap it cannot close (its queue lost events,
// or its numbering restarted): the missing numbers stay missing, and the
// audit records that they were skipped. ErrNotFound when there is no such
// node.
func (p *PG) ResyncNodeEvents(ctx context.Context, node, kind string, next int64) error {
	if next < 1 {
		return fmt.Errorf("store: resync %s %s: next sequence %d is below 1", node, kind, next)
	}
	return p.withWrite(ctx, fmt.Sprintf("node events resync: %s %s from %d", node, kind, next), func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			INSERT INTO node_event_progress (node, kind, seq)
			SELECT id, $2, $3 - 1 FROM nodes WHERE id=$1 FOR NO KEY UPDATE
			ON CONFLICT (node, kind) DO UPDATE SET seq = $3 - 1`, node, kind, next)
		if err != nil {
			return fmt.Errorf("store: resync node events: %w", err)
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return nil
	})
}

// ── forwarded events ──

// NodeEvent is one event a node forwarded: the event as JSON, with the
// node's sequence number for its kind.
type NodeEvent struct {
	Seq   int64           `json:"seq"`
	Event json.RawMessage `json:"event"`
}

// ErrEventGap reports a batch that does not continue where the last
// acknowledged one ended: the node must resend from the next number.
var ErrEventGap = errors.New("store: events arrived with a gap")

// NodeKinds are the event kinds a node forwards: the kinds its services keep
// on their local queues (spool.Kind*).
var NodeKinds = []string{spool.KindAcct, spool.KindAuthn, spool.KindAuthz, spool.KindRadiusAcct, spool.KindRadiusAuthn, spool.KindRadiusAuthz, spool.KindDHCPObservation}

// IngestNodeEvents stores one forwarded batch of a node's events in a
// single transaction with the node's progress. Each event carries its
// sequence number; one that is not newer than the last acknowledged
// number was stored before (the acknowledgement was lost) and is
// skipped. A gap — a new event that does not follow the last
// acknowledged number — is refused with ErrEventGap so nothing is filed
// with a hole in it. It returns the highest sequence number
// acknowledged.
func (p *PG) IngestNodeEvents(ctx context.Context, node, site, kind string, events []NodeEvent) (int64, error) {
	var acked, highest int64
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// Only a node that exists delivers: its token was checked a moment
		// ago, but it may have been deleted since.
		if err := tx.QueryRow(ctx, `SELECT 1 FROM nodes WHERE id = $1 AND site = $2 AND NOT disabled FOR NO KEY UPDATE`, node, site).
			Scan(new(int)); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return fmt.Errorf("store: node: %w", err)
		}
		acked = 0
		if err := tx.QueryRow(ctx,
			`SELECT seq FROM node_event_progress WHERE node = $1 AND kind = $2`, node, kind).
			Scan(&acked); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("store: node progress: %w", err)
		}
		// A refused batch answers with what is acknowledged, so that the
		// gap is named correctly: from here to the node's oldest event.
		highest = acked
		// The batch must run upwards; what is past the acknowledged number
		// must also run on from it, so nothing is filed with a hole.
		var fresh []NodeEvent
		for i, ev := range events {
			if i > 0 && ev.Seq <= events[i-1].Seq {
				return ErrEventGap
			}
			if ev.Seq <= acked {
				continue // stored before; its acknowledgement was lost
			}
			if ev.Seq != acked+int64(len(fresh))+1 {
				return ErrEventGap
			}
			fresh = append(fresh, ev)
		}
		if n := len(events); n > 0 && events[n-1].Seq > highest {
			highest = events[n-1].Seq
		}
		var err error
		switch kind {
		case spool.KindDHCPObservation:
			err = ingestDHCPObservations(ctx, tx, node, site, fresh)
		case "acct":
			rows := make([]model.AcctEvent, 0, len(fresh))
			for _, ev := range fresh {
				var e model.AcctEvent
				if err = json.Unmarshal(ev.Event, &e); err != nil {
					return fmt.Errorf("store: node %s acct event %d: %w", node, ev.Seq, err)
				}
				e.Node, e.Site = node, site
				rows = append(rows, e)
			}
			err = copyAcct(ctx, tx, site, rows)
		case "authn":
			rows := make([]model.AuthEvent, 0, len(fresh))
			for _, ev := range fresh {
				var e model.AuthEvent
				if err = json.Unmarshal(ev.Event, &e); err != nil {
					return fmt.Errorf("store: node %s authn event %d: %w", node, ev.Seq, err)
				}
				e.Node, e.Site = node, site
				rows = append(rows, e)
			}
			err = copyAuthn(ctx, tx, site, rows)
		case spool.KindAuthz, spool.KindRadiusAuthz:
			rows := make([]model.AuthzEvent, 0, len(fresh))
			for _, ev := range fresh {
				var e model.AuthzEvent
				if err = json.Unmarshal(ev.Event, &e); err != nil {
					return fmt.Errorf("store: node %s authz event %d: %w", node, ev.Seq, err)
				}
				e.Node, e.Site = node, site
				rows = append(rows, e)
			}
			for i := range rows {
				if kind == spool.KindRadiusAuthz {
					rows[i].Protocol = "radius"
				} else {
					rows[i].Protocol = "tacacs"
				}
			}
			err = copyAuthz(ctx, tx, site, rows)
		case spool.KindRadiusAcct:
			rows := make([]model.RadiusAcctEvent, 0, len(fresh))
			for _, ev := range fresh {
				var e model.RadiusAcctEvent
				if err = json.Unmarshal(ev.Event, &e); err != nil {
					return fmt.Errorf("store: node %s %s event %d: %w", node, kind, ev.Seq, err)
				}
				e.Node, e.Site = node, site
				rows = append(rows, e)
			}
			err = copyAcctRadius(ctx, tx, site, rows)
			if err == nil {
				err = trackRadiusSessions(ctx, tx, rows)
			}
		case spool.KindRadiusAuthn:
			rows := make([]model.AuthEvent, 0, len(fresh))
			for _, ev := range fresh {
				var e model.AuthEvent
				if err = json.Unmarshal(ev.Event, &e); err != nil {
					return fmt.Errorf("store: node %s %s event %d: %w", node, kind, ev.Seq, err)
				}
				e.Node, e.Site = node, site
				rows = append(rows, e)
			}
			err = copyAuthn(ctx, tx, site, rows)
		default:
			return fmt.Errorf("store: unknown event kind %q", kind)
		}
		if err != nil {
			return err
		}
		if highest > acked {
			if _, err := tx.Exec(ctx, `
				INSERT INTO node_event_progress (node, kind, seq) VALUES ($1, $2, $3)
				ON CONFLICT (node, kind) DO UPDATE SET seq = EXCLUDED.seq`,
				node, kind, highest); err != nil {
				return fmt.Errorf("store: node progress: %w", err)
			}
		}
		return nil
	})
	return highest, err
}

// ReplacePendingEnrollment invalidates the previous installer only while the
// node still awaits enrollment. A concurrent successful enrollment wins.
func (p *PG) ReplacePendingEnrollment(ctx context.Context, id, hash string, expires time.Time) (Node, error) {
	return scanNode(p.pool.QueryRow(ctx, `UPDATE nodes SET enroll_hash=$2,enroll_expires=$3
 WHERE id=$1 AND NOT disabled AND token_hash='' AND enroll_hash<>'' AND cardinality(services)>0 RETURNING `+nodeColumns, id, hash, expires))
}
