package store

import (
	"context"
	"encoding/json"
	"time"

	"halocta/internal/model"
)

// Usage reports count completed authentication decisions. Keeping one input log
// avoids double counting authorization and accounting messages for the same login.
type UsageFilter struct {
	From, Until      time.Time
	Scenario, Policy string
	Site             *string
	Page             int
}

// Old rows can still identify their medium from standard attributes. A
// virtual port and the name of a policy do not identify VPN service.
const accessTypeSQL = `CASE
	WHEN protocol='tacacs' THEN 'management'
	WHEN coalesce(endpoint_info->>'access_type','')<>'' THEN endpoint_info->>'access_type'
	WHEN method LIKE 'portal%' THEN 'portal'
	WHEN method='mab' THEN 'mab'
	WHEN coalesce(endpoint_info->>'ssid','')<>'' OR lower(endpoint_info->>'port_type') IN ('wireless-802.11','19') THEN 'wireless'
	WHEN lower(endpoint_info->>'port_type') IN ('ethernet','15') THEN 'wired'
	ELSE 'unknown' END`

const usageFacts = `WITH facts AS MATERIALIZED (
	SELECT ts, site, username, source, nas_ip, protocol, method,
		CASE WHEN protocol='radius' AND method NOT LIKE 'portal%' THEN reason ELSE '' END AS policy,
		` + accessTypeSQL + ` AS scenario
	FROM authn_logs WHERE ts >= $1 AND ts < $2 AND username<>'' AND username<>$3 AND result='success'
	AND (protocol='radius' OR (protocol='tacacs' AND method IN ('ascii','pap')))
), selected AS MATERIALIZED (
	SELECT * FROM facts WHERE
		CASE WHEN $4='policy' THEN protocol='radius' AND policy<>'' AND policy=$5 WHEN $4='vpn' THEN scenario IN ('vpn','vpn-ssl','vpn-ikev1','vpn-ikev2','vpn-l2tp','vpn-pptp')
			WHEN $4='endpoint' THEN scenario='mab'
			WHEN $4='other' THEN scenario='unknown'
			ELSE scenario=$4 END
), scoped AS MATERIALIZED (
	SELECT * FROM selected WHERE $6::text IS NULL OR site=$6
), people AS MATERIALIZED (
	SELECT username, source, count(*) AS logins, count(DISTINCT nullif(site,'')) AS sites,
		min(ts) AS first_seen,max(ts) AS last_seen
	FROM scoped GROUP BY username,source
) `

func (p *PG) UsageReport(ctx context.Context, f UsageFilter) (json.RawMessage, error) {
	var result json.RawMessage
	err := p.pool.QueryRow(ctx, usageFacts+`SELECT jsonb_build_object(
	'from',$1::timestamptz,'until',$2::timestamptz,
	'accounts',(SELECT count(*) FROM people),'repeat_accounts',(SELECT count(*) FROM people WHERE logins>1),
	'cross_site',(SELECT count(*) FROM people WHERE sites>1),'logins',(SELECT count(*) FROM scoped),
	'policy_options',coalesce((SELECT jsonb_agg(n ORDER BY n) FROM (SELECT DISTINCT policy AS n FROM facts WHERE policy<>'') p),'[]'),
	'site_options',coalesce((SELECT jsonb_agg(n ORDER BY n) FROM (SELECT DISTINCT site AS n FROM selected) p),'[]'),
	'by_site',coalesce((SELECT jsonb_agg(s ORDER BY accounts DESC,site) FROM
		(SELECT site,count(DISTINCT (source,username)) AS accounts,count(*) AS logins FROM scoped GROUP BY site) s),'[]'),
	'daily',coalesce((SELECT jsonb_agg(d ORDER BY day) FROM
		(SELECT (ts AT TIME ZONE 'UTC')::date AS day,count(DISTINCT (source,username)) AS accounts,count(*) AS logins FROM scoped GROUP BY 1) d),'[]'),
	'people',coalesce((SELECT jsonb_agg(x ORDER BY logins DESC,username,source) FROM
		(SELECT * FROM people ORDER BY logins DESC,username,source LIMIT 25 OFFSET $7) x),'[]')
	)`, f.From, f.Until, model.ProbeUser, f.Scenario, f.Policy, f.Site, (f.Page-1)*25).Scan(&result)
	return result, err
}

func (p *PG) ExportUsage(ctx context.Context, f UsageFilter, emit func(string, string, int, int, time.Time, time.Time) error) error {
	rows, err := p.pool.Query(ctx, usageFacts+`SELECT username,source,logins,sites,first_seen,last_seen FROM people ORDER BY logins DESC,username,source`, f.From, f.Until, model.ProbeUser, f.Scenario, f.Policy, f.Site)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var username, source string
		var logins, sites int
		var first, last time.Time
		if err := rows.Scan(&username, &source, &logins, &sites, &first, &last); err != nil {
			return err
		}
		if err := emit(username, source, logins, sites, first, last); err != nil {
			return err
		}
	}
	return rows.Err()
}
