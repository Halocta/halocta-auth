package store

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"halocta/internal/model"
)

type DHCPObservationPage struct {
	Total        int                     `json:"total"`
	Observations []model.DHCPObservation `json:"observations"`
}

func printable(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func validDHCPObservation(e *model.DHCPObservation, n model.DHCPNetwork, now time.Time) bool {
	if n.Mode == "disabled" || e.Network != n.ID || e.Generation != n.Generation || e.Source != n.Mode || e.VLAN != n.VLAN ||
		e.ObservedAt.Before(now.Add(-30*24*time.Hour)) || e.ObservedAt.After(now.Add(2*time.Minute)) {
		return false
	}
	mac, err := net.ParseMAC(e.MAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" {
		return false
	}
	e.MAC = mac.String()
	prefix, err := netip.ParsePrefix(n.CIDR)
	if err != nil {
		return false
	}
	if n.Mode == "relay" && e.Relay == "" {
		return false
	}
	for _, raw := range []string{e.Relay, e.IP} {
		if raw == "" {
			continue
		}
		ip, ok := model.DHCPIPv4(raw)
		if !ok || !prefix.Contains(ip) || ip == prefix.Addr() || !prefix.Contains(ip.Next()) {
			return false
		}
	}
	if !printable(e.Hostname, 255) || !printable(e.VendorClass, 255) || !printable(e.Evidence, 160) || len(e.ParameterList) > 255 {
		return false
	}
	for _, opt := range e.ParameterList {
		if opt < 0 || opt > 255 {
			return false
		}
	}
	if !slices.Contains([]string{"", "Apple", "Android"}, e.Platform) ||
		!slices.Contains([]string{"", "Windows", "Android", "ChromeOS", "iOS", "macOS", "Linux"}, e.OSFamily) ||
		!slices.Contains([]string{"", "Phone", "Tablet", "Computer", "Printer"}, e.DeviceType) {
		return false
	}
	if e.Confidence == "unknown" {
		return e.Platform == "" && e.OSFamily == "" && e.DeviceType == ""
	}
	return e.Confidence == "inferred" && (e.Platform != "" || e.OSFamily != "" || e.DeviceType != "") && e.Evidence != ""
}

func ingestDHCPObservations(ctx context.Context, tx pgx.Tx, node, site string, events []NodeEvent) error {
	if len(events) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT settings FROM site_dhcp_networks WHERE site=$1 AND
		(primary_node=$2 OR standby_node=$2) ORDER BY id FOR SHARE`, site, node)
	if err != nil {
		return err
	}
	networks := map[string]model.DHCPNetwork{}
	for rows.Next() {
		var n model.DHCPNetwork
		if err = rows.Scan(&n); err != nil {
			rows.Close()
			return err
		}
		networks[n.ID] = n
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return err
	}
	now := time.Now().UTC()
	batch := new(pgx.Batch)
	for _, ev := range events {
		var e model.DHCPObservation
		// Offline agents may report obsolete scopes or packets that cannot produce a
		// valid fingerprint. Consume the sequence so newer observations still arrive.
		if len(ev.Event) > 8192 || json.Unmarshal(ev.Event, &e) != nil {
			continue
		}
		n, ok := networks[e.Network]
		if !ok || !validDHCPObservation(&e, n, now) {
			continue
		}
		e.AssignedIP = ""
		e.LeaseExpiresAt = time.Time{}
		e.LastAccountingIP = ""
		e.LastAccountingAt = time.Time{}
		e.Node = ""
		e.FirstSeen = time.Time{}
		e.FingerprintAt = time.Time{}
		e.RefineFingerprint()
		if e.Confidence == "inferred" {
			e.FingerprintAt = e.ObservedAt
		}
		batch.Queue(`INSERT INTO site_dhcp_observations AS d(site,network,generation,mac,node,first_seen,last_seen,observation)
			VALUES($1,$2,$3,$4,$5,$6,$6,$7)
			ON CONFLICT(site,network,mac) DO UPDATE SET
			first_seen=LEAST(d.first_seen,EXCLUDED.first_seen),last_seen=GREATEST(d.last_seen,EXCLUDED.last_seen),
			observation=CASE
			  WHEN EXCLUDED.last_seen<=d.last_seen THEN d.observation
			  WHEN EXCLUDED.observation->>'confidence'='unknown' AND d.observation->>'confidence'='inferred'
			   AND (d.observation->>'fingerprint_at')::timestamptz >= EXCLUDED.last_seen-interval '1 hour'
			   AND NOT (EXCLUDED.observation ?| array['vendor_class','parameter_list'])
			   AND (NOT EXCLUDED.observation ? 'hostname' OR EXCLUDED.observation->>'hostname'=d.observation->>'hostname')
			   AND (NOT EXCLUDED.observation ? 'ip' OR NOT d.observation ? 'ip' OR EXCLUDED.observation->>'ip'=d.observation->>'ip')
			  THEN EXCLUDED.observation || jsonb_strip_nulls(jsonb_build_object(
			    'confidence','inferred','fingerprint_at',d.observation->'fingerprint_at','evidence',d.observation->'evidence',
			    'platform',d.observation->'platform','device_type',d.observation->'device_type','os_family',d.observation->'os_family'))
			  ELSE EXCLUDED.observation END,
			node=CASE WHEN EXCLUDED.last_seen>d.last_seen THEN EXCLUDED.node ELSE d.node END`,
			site, n.ID, n.Generation, e.MAC, node, e.ObservedAt, e)
	}
	if batch.Len() > 0 {
		if err = tx.SendBatch(ctx, batch).Close(); err != nil {
			return err
		}
	}
	return nil
}

// PruneDHCP removes expired records even when every collector is offline.
func (p *PG) PruneDHCP(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, `WITH released AS (
		DELETE FROM site_dhcp_retirements WHERE acknowledged_at+lease_seconds*interval '1 second'<=now()
	) DELETE FROM site_dhcp_observations WHERE last_seen < now()-interval '30 days'`)
	if err != nil {
		return err
	}
	// Keep pruning leases on a rolling upgrade, even before the new table exists.
	_, err = p.pool.Exec(ctx, `DELETE FROM site_dhcp_samples WHERE sampled_at < now()-interval '30 days'`)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
		return nil
	}
	return err
}

// Each fresh assigned node contributes its view of the MAC. Conflicting HA
// responses (including a release visible on one peer) suppress the binding.
const dhcpLeaseJoin = ` LEFT JOIN LATERAL (
	SELECT min(client.ip) AS ip, min((l.binding->>'expires')::timestamptz) AS expires
	FROM nodes lease_node
	CROSS JOIN LATERAL (SELECT lease_node.status #> ARRAY['dhcp_leases','scopes',d.network] AS info) scope
	CROSS JOIN LATERAL (SELECT nullif(scope.info #>> ARRAY['clients',d.mac],'') AS ip) client
	CROSS JOIN LATERAL (SELECT scope.info #> ARRAY['leases',client.ip] AS binding) l
	WHERE net.settings->>'mode'='server' AND lease_node.site=d.site
	  AND lease_node.id IN (net.primary_node,net.standby_node) AND NOT lease_node.disabled AND lease_node.token_hash<>''
	  AND lease_node.last_seen >= now()-interval '2 minutes'
	  AND (lease_node.status#>>'{dhcp_leases,sampled}')::timestamptz >= now()-interval '2 minutes'
	  AND lease_node.status #>> '{service_status,dhcp,state}'='running'
	  AND lease_node.status #>> '{service_status,dhcp,reporting}'='true'
	  AND (scope.info->>'generation')::bigint = d.generation
	HAVING count(*)>0 AND count(*)=count(l.binding) AND count(DISTINCT client.ip)=1
	  AND bool_and((l.binding->>'expires')::timestamptz>now())
	  AND bool_and(client.ip::inet <<= (net.settings->>'cidr')::cidr)
) lease ON true `
const dhcpRecord = `(d.observation - ARRAY['assigned_ip','lease_expires_at','last_accounting_ip','last_accounting_at']) || jsonb_strip_nulls(jsonb_build_object('first_seen',d.first_seen,'node',d.node,'assigned_ip',lease.ip,'lease_expires_at',lease.expires))`

func (p *PG) DHCPObservations(ctx context.Context, site, network, query string, limit, offset int) (DHCPObservationPage, error) {
	var page DHCPObservationPage
	// A single snapshot makes count, page and site existence consistent during
	// concurrent uploads, network edits, and deletion of a site.
	err := p.pool.QueryRow(ctx, `WITH hits AS MATERIALIZED (
		SELECT d.* FROM site_dhcp_observations d WHERE d.site=$1 AND ($2='' OR d.network=$2)
		AND d.last_seen >= now()-interval '30 days'
		AND ($3='' OR strpos(lower(concat_ws(' ',d.mac,d.node,d.network,d.observation->>'hostname',
			d.observation->>'ip',d.observation->>'platform',d.observation->>'vendor_class',d.observation->>'os_family',
			d.observation->>'device_type')),lower($3))>0)),
		visible AS MATERIALIZED (
			SELECT `+dhcpRecord+` AS item, d.last_seen,d.network,d.mac,net.settings
			FROM (SELECT * FROM hits ORDER BY last_seen DESC,network,mac LIMIT $4 OFFSET $5) d
			JOIN site_dhcp_networks net ON (net.site,net.id,net.generation)=(d.site,d.network,d.generation)
			`+dhcpLeaseJoin+`),
		missing AS MATERIALIZED (
			SELECT * FROM visible WHERE NOT (item ?| ARRAY['ip','assigned_ip']) AND settings->>'mode'<>'disabled'),
		accounting AS (
			SELECT m.network,m.mac,max(a.ts) AS sampled,min(host(client.ip)) AS ip
			FROM missing m JOIN acct_radius a ON a.site=$1 AND a.endpoint_info->>'mac'=m.mac
			  AND a.ts BETWEEN m.last_seen-interval '10 minutes' AND m.last_seen+interval '10 minutes'
			CROSS JOIN LATERAL (SELECT CASE WHEN a.framed_ip ~ '^[0-9]{1,3}([.][0-9]{1,3}){3}$'
			    AND pg_input_is_valid(a.framed_ip,'inet') THEN a.framed_ip::inet END AS ip) client
			WHERE a.ts BETWEEN (SELECT min(last_seen)-interval '10 minutes' FROM missing)
			               AND (SELECT max(last_seen)+interval '10 minutes' FROM missing)
			  AND a.status IN ('start','update','stop') AND a.nas_ip<>''
			  AND (COALESCE(jsonb_array_length(NULLIF(m.settings->'nas_ips','null'::jsonb)),0)=0 OR m.settings->'nas_ips' ? a.nas_ip)
			  AND client.ip <<= (m.settings->>'cidr')::cidr
			  AND host(client.ip) <> host(network((m.settings->>'cidr')::cidr))
			  AND host(client.ip) <> host(broadcast((m.settings->>'cidr')::cidr))
			  AND host(client.ip) NOT IN (a.nas_ip, COALESCE(m.item->>'relay',''), COALESCE(m.settings->>'gateway',''))
			  AND NOT EXISTS (SELECT FROM site_dhcp_networks peer WHERE peer.site=$1 AND peer.id<>m.network
			    AND peer.settings->>'mode'<>'disabled' AND client.ip <<= (peer.settings->>'cidr')::cidr
			    AND (COALESCE(jsonb_array_length(NULLIF(peer.settings->'nas_ips','null'::jsonb)),0)=0 OR peer.settings->'nas_ips' ? a.nas_ip))
			GROUP BY m.network,m.mac HAVING count(DISTINCT (a.nas_ip,client.ip))=1)
		SELECT (SELECT count(*) FROM hits), COALESCE((SELECT jsonb_agg(v.item ||
			jsonb_strip_nulls(jsonb_build_object('last_accounting_ip',a.ip,'last_accounting_at',a.sampled))
			ORDER BY v.last_seen DESC,v.network,v.mac)
			FROM visible v LEFT JOIN accounting a USING (network,mac)),'[]'::jsonb)
		FROM sites WHERE name=$1`, site, network, query, limit, offset).Scan(&page.Total, &page.Observations)
	if errors.Is(err, pgx.ErrNoRows) {
		return page, ErrNotFound
	}
	for i := range page.Observations {
		page.Observations[i].RefineFingerprint()
	}
	return page, err
}
