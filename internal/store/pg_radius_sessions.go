package store

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"halocta/internal/coa"
	"halocta/internal/model"
	"halocta/internal/session"
)

// Accounting may legitimately report a link-local address before a lease is
// obtained. Keep it as accounting evidence, independently of a DHCP binding.
func radiusClientIPv4(raw string) string {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || ip.IsLoopback() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 {
		return ""
	}
	return ip.String()
}

func trackRadiusSessions(ctx context.Context, tx pgx.Tx, events []model.RadiusAcctEvent) error {
	batch := &pgx.Batch{}
	for _, e := range events {
		if e.NASIP == "" || e.SessionID == "" || (e.Status != "start" && e.Status != "update" && e.Status != "stop") {
			continue
		}
		start := e.Time
		if e.Status != "start" {
			start = start.Add(-time.Duration(max(0, min(e.SessionTime, 2147483647))) * time.Second)
		}
		var framedIP *string
		if ip := radiusClientIPv4(e.FramedIP); ip != "" {
			framedIP = &ip
		}
		batch.Queue(`
			INSERT INTO radius_site_sessions (node, nas, session_id, username, port, started_at, last_seen, active, endpoint_info, framed_ip)
			SELECT $1, $2, $3, $4, $5, $6, $7, $8, $10, $11 WHERE $7 > now() - interval '25 hours'
			ON CONFLICT (node, nas, session_id) DO UPDATE SET
				id = CASE WHEN NOT radius_site_sessions.active AND EXCLUDED.active THEN EXCLUDED.id ELSE radius_site_sessions.id END,
				started_at = CASE WHEN NOT radius_site_sessions.active AND EXCLUDED.active THEN EXCLUDED.started_at ELSE radius_site_sessions.started_at END,
				username = COALESCE(NULLIF(EXCLUDED.username, ''), radius_site_sessions.username),
				port = COALESCE(NULLIF(EXCLUDED.port, ''), radius_site_sessions.port),
				framed_ip = CASE WHEN NOT radius_site_sessions.active OR
                    (EXCLUDED.username<>'' AND radius_site_sessions.username<>'' AND EXCLUDED.username<>radius_site_sessions.username) OR
					EXCLUDED.endpoint_info->>'mac' <> radius_site_sessions.endpoint_info->>'mac' THEN EXCLUDED.framed_ip
					ELSE COALESCE(EXCLUDED.framed_ip,radius_site_sessions.framed_ip) END,
				endpoint_info = CASE
					WHEN NOT radius_site_sessions.active OR
					     (EXCLUDED.username<>'' AND radius_site_sessions.username<>'' AND EXCLUDED.username<>radius_site_sessions.username) OR
					     (EXCLUDED.endpoint_info->>'mac' <> radius_site_sessions.endpoint_info->>'mac')
					    THEN EXCLUDED.endpoint_info
					WHEN EXCLUDED.endpoint_info IS NULL THEN radius_site_sessions.endpoint_info
					WHEN radius_site_sessions.endpoint_info IS NULL THEN EXCLUDED.endpoint_info
					WHEN $9='update' AND radius_site_sessions.endpoint_info ? 'access_policy'
						THEN radius_site_sessions.endpoint_info || (EXCLUDED.endpoint_info - 'access_type' - 'access_evidence' - 'observed_access_type' - 'access_policy')
					WHEN $9='update' AND radius_site_sessions.endpoint_info->>'access_type' IN ('portal','mab')
						AND EXCLUDED.endpoint_info->>'access_type' IN ('wired','wireless')
						THEN radius_site_sessions.endpoint_info || (EXCLUDED.endpoint_info - 'access_type' - 'access_evidence')
					WHEN EXCLUDED.endpoint_info->>'mac' IS NULL THEN radius_site_sessions.endpoint_info || (EXCLUDED.endpoint_info - 'observation')
					ELSE radius_site_sessions.endpoint_info || EXCLUDED.endpoint_info END,
				last_seen = EXCLUDED.last_seen, active = EXCLUDED.active
			WHERE EXCLUDED.last_seen > radius_site_sessions.last_seen
				AND (radius_site_sessions.active OR $9 <> 'update')`,
			e.Node, e.NASIP, e.SessionID, e.Username, e.Attrs["NAS-Port"], start, e.Time, e.Status != "stop", e.Status, e.Endpoint, framedIP)
	}
	if batch.Len() == 0 {
		return nil
	}
	if err := tx.SendBatch(ctx, batch).Close(); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM radius_site_sessions WHERE last_seen <= now() - interval '25 hours'`)
	return err
}

// RadiusSiteSessions lists online sessions reconstructed from forwarded accounting.
func (p *PG) RadiusSiteSessions(ctx context.Context) ([]session.Entry, error) {
	rows, err := p.pool.Query(ctx, `
		SELECT s.id, s.username, s.nas, s.port, s.started_at, n.site, n.id, s.session_id, COALESCE(host(client.ip),''),
               (s.endpoint_info - 'dhcp')
               || CASE WHEN ep.device_type <> '' THEN jsonb_build_object('type', ep.device_type, 'type_source', 'inventory') ELSE '{}'::jsonb END
               || COALESCE(h.profile,'{}'::jsonb),
		       COALESCE(CASE WHEN d.expires_at <= now() AND d.status IN ('pending','running')
		                     THEN 'expired' ELSE d.status END, '')
		FROM radius_site_sessions s JOIN nodes n ON n.id = s.node
		LEFT JOIN LATERAL (
			SELECT CASE WHEN count(DISTINCT r.framed_ip)=1 THEN min(r.framed_ip) END AS ip FROM acct_radius r
			WHERE s.framed_ip IS NULL AND r.site=n.site AND r.node_id=s.node AND r.nas_ip=s.nas
			  AND r.session_id=s.session_id AND r.username=s.username AND r.endpoint_info->>'mac'=s.endpoint_info->>'mac'
			  AND r.status IN ('start','update') AND r.framed_ip<>'' AND r.framed_ip<>r.nas_ip AND r.ts BETWEEN s.started_at AND s.last_seen
			  AND (r.status='start' OR r.session_time BETWEEN 1 AND 90000)
			  AND abs(extract(epoch FROM r.ts-s.started_at) - CASE WHEN r.status='start' THEN 0 ELSE r.session_time END)<=1
			GROUP BY r.ts ORDER BY r.ts DESC LIMIT 1
		) archived ON true
		CROSS JOIN LATERAL (SELECT COALESCE(s.framed_ip,
            CASE WHEN archived.ip ~ `+radiusIPv4Pattern+` AND archived.ip !~ `+invalidRadiusFirstOctet+`
                 THEN archived.ip::inet END) AS ip) client
		LEFT JOIN endpoints ep ON ep.mac = s.endpoint_info->>'mac'
		LEFT JOIN LATERAL (
			SELECT CASE WHEN count(*)=1 THEN jsonb_build_object('dhcp',(jsonb_agg(candidate)->0)) END AS profile
			FROM (
				SELECT `+dhcpRecord+` AS candidate
				FROM site_dhcp_observations d JOIN site_dhcp_networks net ON
					net.site=d.site AND net.id=d.network AND net.generation=d.generation
				`+dhcpLeaseJoin+`
				WHERE d.site=n.site AND d.mac=s.endpoint_info->>'mac'
				  AND d.last_seen >= greatest(s.started_at - interval '10 minutes',now() - interval '25 hours')
				  AND (net.settings->'nas_ips' ? s.nas OR (client.ip IS NOT NULL
					AND COALESCE(lease.ip,d.observation->>'ip')=host(client.ip)
					AND client.ip <<= (net.settings->>'cidr')::cidr
					AND COALESCE(jsonb_array_length(NULLIF(net.settings->'nas_ips','null'::jsonb)),0)=0))
				  AND (client.ip IS NULL OR client.ip <<= (net.settings->>'cidr')::cidr)
				  AND (client.ip IS NULL OR COALESCE(lease.ip,d.observation->>'ip') IS NULL OR COALESCE(lease.ip,d.observation->>'ip')=host(client.ip))
				  AND NOT EXISTS (SELECT FROM site_dhcp_networks peer WHERE peer.site=d.site
				    AND peer.id<>net.id AND peer.settings->>'mode'<>'disabled'
				    AND (peer.settings->'nas_ips' ? s.nas OR (client.ip IS NOT NULL
					AND COALESCE(jsonb_array_length(NULLIF(peer.settings->'nas_ips','null'::jsonb)),0)=0))
				    AND (client.ip IS NULL OR client.ip <<= (peer.settings->>'cidr')::cidr))
				LIMIT 2
			) possible
		) h ON true
		LEFT JOIN LATERAL (SELECT status, expires_at FROM radius_disconnects
			WHERE session = s.id ORDER BY id DESC LIMIT 1) d ON true
		WHERE s.active AND s.last_seen > now() - interval '25 hours'
		  AND ($1::text[] IS NULL OR (n.site<>'' AND n.site=ANY($1)))
        ORDER BY s.last_seen DESC, s.id DESC LIMIT 5000`, managementSites(ctx))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []session.Entry
	for rows.Next() {
		var e session.Entry
		var id int64
		var started time.Time
		if err := rows.Scan(&id, &e.Username, &e.NAS, &e.Port, &started, &e.Site, &e.Node, &e.AccountingID, &e.FramedIP, &e.Endpoint, &e.DisconnectStatus); err != nil {
			return nil, err
		}
		e.FramedIP = radiusClientIPv4(e.FramedIP)
		if e.Endpoint != nil && e.Endpoint.DHCP != nil {
			e.Endpoint.DHCP.RefineFingerprint()
		}
		e.Protocol, e.ID, e.StartedAt = "radius", "site:"+strconv.FormatInt(id, 10), started.UTC().Format(time.RFC3339)
		out = append(out, e)
	}
	return out, rows.Err()
}

// FillLocalRadiusClientIPs resolves the accounting address of Redis sessions
// written by standalone sidecars, including entries created before an upgrade.
func (p *PG) FillLocalRadiusClientIPs(ctx context.Context, sessions []session.Entry) error {
	var ids, users, nases, macs []string
	var starts []time.Time
	var indices []int
	for i, s := range sessions {
		if s.Protocol != "radius" || s.Site != "" || s.ID == "" || s.NAS == "" || s.Username == "" ||
			s.Endpoint == nil || s.Endpoint.MAC == "" || s.FramedIP != "" {
			continue
		}
		started, err := time.Parse(time.RFC3339, s.StartedAt)
		if err != nil {
			continue
		}
		ids = append(ids, s.ID)
		users = append(users, s.Username)
		nases = append(nases, s.NAS)
		macs = append(macs, s.Endpoint.MAC)
		starts = append(starts, started)
		indices = append(indices, i)
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := p.pool.Query(ctx, `
        SELECT s.ord, min(r.framed_ip) FROM unnest($1::text[],$2::text[],$3::text[],$4::text[],$5::timestamptz[])
        WITH ORDINALITY AS s(id,username,nas,mac,started,ord) JOIN acct_radius r
          ON r.site='' AND r.nas_ip=s.nas AND r.username=s.username AND r.session_id=s.id
          AND r.status IN ('start','update') AND r.framed_ip<>'' AND r.framed_ip<>r.nas_ip AND r.endpoint_info->>'mac'=s.mac
          AND r.ts BETWEEN s.started-interval '2 seconds' AND s.started+interval '25 hours'
          AND (r.status='start' OR r.session_time BETWEEN 1 AND 90000)
          AND abs(extract(epoch FROM r.ts-s.started) - CASE WHEN r.status='start' THEN 0 ELSE r.session_time END)<=2
        GROUP BY s.ord HAVING count(DISTINCT r.framed_ip)=1 AND count(DISTINCT r.node_id)=1`, ids, users, nases, macs, starts)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ordinal int
		var ip string
		if err := rows.Scan(&ordinal, &ip); err != nil {
			return err
		}
		sessions[indices[ordinal-1]].FramedIP = radiusClientIPv4(ip)
	}
	return rows.Err()
}

func (p *PG) EnqueueRadiusDisconnect(ctx context.Context, sessionID int64) (int64, error) {
	var id int64
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var node string
		err := tx.QueryRow(ctx, `
			SELECT s.node FROM radius_site_sessions s JOIN nodes n ON n.id = s.node
			WHERE s.id = $1 AND s.active AND s.last_seen > now() - interval '25 hours'
				AND ($2::text[] IS NULL OR (n.site<>'' AND n.site=ANY($2)))
                AND NOT n.disabled AND n.token_hash <> '' FOR UPDATE OF s,n`, sessionID, managementSites(ctx)).Scan(&node)
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `
			SELECT id FROM radius_disconnects WHERE session = $1 AND expires_at > now()
				AND status IN ('pending','running') ORDER BY id DESC LIMIT 1`, sessionID).Scan(&id)
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM radius_disconnects WHERE expires_at < now() - interval '7 days'`); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO radius_disconnects (node, session) VALUES ($1, $2) RETURNING id`, node, sessionID).Scan(&id)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrNotFound
	}
	return id, err
}

func (p *PG) ClaimRadiusDisconnect(ctx context.Context, node, tokenHash, claimToken string) (*coa.Command, error) {
	var c coa.Command
	err := p.pool.QueryRow(ctx, `
		WITH job AS (
			SELECT d.id, d.expires_at, s.nas, s.username, s.session_id
			FROM radius_disconnects d JOIN radius_site_sessions s ON s.id = d.session
			JOIN nodes n ON n.id = d.node
			WHERE d.node = $1 AND n.token_hash = $2 AND NOT n.disabled
			  AND (d.status = 'pending' OR (d.status = 'running' AND d.claim_token = $3))
			  AND d.expires_at > now() + interval '5 seconds'
			  AND s.active AND s.last_seen > now() - interval '25 hours'
			ORDER BY (d.status = 'running') DESC, d.id LIMIT 1 FOR UPDATE OF d SKIP LOCKED
		)
		UPDATE radius_disconnects d SET status = 'running', claim_token = $3 FROM job WHERE d.id = job.id
		RETURNING d.id, job.nas, job.username, job.session_id, job.expires_at`, node, tokenHash, claimToken).
		Scan(&c.ID, &c.NAS, &c.Username, &c.SessionID, &c.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

func (p *PG) FinishRadiusDisconnect(ctx context.Context, node string, id int64, status, message string) (bool, error) {
	changed := false
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var sessionID int64
		err := tx.QueryRow(ctx, `
			UPDATE radius_disconnects SET status = $3, error = $4 WHERE id = $1 AND node = $2 AND status = 'running'
			RETURNING session`, id, node, status, message).Scan(&sessionID)
		if errors.Is(err, pgx.ErrNoRows) {
			var current string
			if err := tx.QueryRow(ctx, `SELECT status FROM radius_disconnects WHERE id=$1 AND node=$2`, id, node).Scan(&current); err != nil {
				return err
			}
			if current != status {
				return ErrNotFound
			}
			return nil
		}
		if err != nil {
			return err
		}
		changed = true
		if status == "acked" {
			_, err = tx.Exec(ctx, `UPDATE radius_site_sessions SET active = false, last_seen = GREATEST(last_seen, now()) WHERE id = $1`, sessionID)
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return changed, err
}

func (p *PG) RadiusDisconnectResult(ctx context.Context, id int64) (coa.Result, error) {
	var result coa.Result
	err := p.pool.QueryRow(ctx, `
		SELECT CASE WHEN expires_at <= now() AND status IN ('pending','running') THEN 'expired' ELSE status END, error
		FROM radius_disconnects d WHERE id = $1
        AND ($2::text[] IS NULL OR EXISTS (SELECT 1 FROM nodes n WHERE n.id=d.node AND n.site<>'' AND n.site=ANY($2)))`, id, managementSites(ctx)).Scan(&result.Status, &result.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return result, err
}
