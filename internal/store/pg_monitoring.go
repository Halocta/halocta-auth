package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"halocta/internal/model"
)

type FailureBreakdown struct {
	Dimension string `json:"dimension"`
	Label     string `json:"label"`
	Protocol  string `json:"protocol"`
	Current   int    `json:"current"`
	Previous  int    `json:"previous"`
}

// Compare consecutive rolling days. Rank sites per protocol so every site
// link can open the matching authentication log.
func (p *PG) failureBreakdown(ctx context.Context) ([]FailureBreakdown, error) {
	rows, err := p.pool.Query(ctx, `WITH failures AS (
        SELECT ts,site,result,protocol FROM authn_logs
        WHERE ts >= now()-interval '48 hours' AND ts < now() AND result <> 'success'
        AND username <> $1 AND protocol IN ('radius','tacacs')
        UNION ALL
        SELECT at,'' AS site,result,'sso' AS protocol FROM sso_runtime_audit
        WHERE at >= now()-interval '48 hours' AND at < now() AND result <> 'success'
        AND username <> $1 AND `+ssoApplicationEventSQL+`
    ), counts AS (
		SELECT CASE WHEN grouping(site)=0 THEN 'site' ELSE 'result' END AS dimension,
		       CASE WHEN grouping(site)=0 THEN site ELSE result END AS label,
		       coalesce(protocol,'') AS protocol,
		       count(*) FILTER (WHERE ts >= now()-interval '24 hours') AS current,
		       count(*) FILTER (WHERE ts < now()-interval '24 hours') AS previous
		FROM failures
		GROUP BY GROUPING SETS ((site,protocol),(result))
	), ranked AS (
		SELECT *, row_number() OVER (PARTITION BY dimension ORDER BY current DESC, label, protocol) AS rank
		FROM counts WHERE current>0
	)
	SELECT dimension,label,protocol,current,previous FROM ranked WHERE rank<=5 ORDER BY dimension,rank`, model.ProbeUser)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[FailureBreakdown])
}

type ReviewEvent struct {
	Time     time.Time `json:"time"`
	Actor    string    `json:"actor"`
	Protocol string    `json:"protocol"`
	Site     string    `json:"site"`
	Object   string    `json:"object"`
	Outcome  string    `json:"outcome"`
	Reason   string    `json:"reason"`
}
type ReviewSection struct {
	Total  int           `json:"total"`
	Events []ReviewEvent `json:"events"`
}

// Each projection contains only fields shown to reviewers. In particular,
// administrator audit detail JSON and returned authentication attributes
// are never exported wholesale.
type reviewQuery struct{ category, columns, source string }

// Keep summary totals, failure previews and exported evidence on one event
// set. As on the dashboard, only completed SSO application decisions count.
const reviewAuthPeriod = ` FROM (
    SELECT ts,username,protocol,site,nas_ip AS subject,method,result,reason
    FROM authn_logs WHERE protocol IN ('radius','tacacs')
    UNION ALL
    SELECT at,username,'sso','',` + ssoApplicationSQL + `,` + ssoMethodSQL + `,result,''
    FROM public.sso_runtime_audit WHERE ` + ssoApplicationEventSQL + `
) decisions WHERE ts >= $1 AND ts < $2 AND username <> $3 `

var reviewQueries = []reviewQuery{
	{"authentication_failure", "ts,username,protocol,site,subject,result,reason", reviewAuthPeriod + `AND result <> 'success'`},
	{"authorization_denial", "ts,username,protocol,site,coalesce(nullif(cmd,''),nullif(device,''),nas_ip),result,concat_ws(' · ',nullif(policy,''),nullif(reason,''))", `FROM authz_logs WHERE ts >= $1 AND ts < $2 AND result='deny'`},
	{"administrative_activity", "ts,username,''::text,''::text,coalesce(detail->>'name',detail->>'username',detail->>'principal',detail->>'node',detail->>'id',detail->>'client_id',''),action,''::text", `FROM admin_audit WHERE ts >= $1 AND ts < $2`},
}

func (q reviewQuery) rows(ctx context.Context, tx pgx.Tx, from, until time.Time, preview bool) (pgx.Rows, error) {
	cols, limit := q.columns, ""
	if preview {
		cols += ",count(*) OVER ()"
		limit = " LIMIT 100"
	}
	args := []any{from, until}
	if q.category == "authentication_failure" {
		args = append(args, model.ProbeUser)
	}
	return tx.Query(ctx, "SELECT "+cols+" "+q.source+" ORDER BY 1 DESC,2,3,4,5,6,7"+limit, args...)
}
func loadReview(ctx context.Context, tx pgx.Tx, from, until time.Time, q reviewQuery) (ReviewSection, error) {
	var s ReviewSection
	rows, err := q.rows(ctx, tx, from, until, true)
	if err != nil {
		return s, err
	}
	defer rows.Close()
	for rows.Next() {
		var e ReviewEvent
		if err := rows.Scan(&e.Time, &e.Actor, &e.Protocol, &e.Site, &e.Object, &e.Outcome, &e.Reason, &s.Total); err != nil {
			return s, err
		}
		s.Events = append(s.Events, e)
	}
	return s, rows.Err()
}
func (p *PG) ExportReview(ctx context.Context, from, until time.Time, emit func(string, ReviewEvent) error) error {
	tx, err := p.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, q := range reviewQueries {
		rows, err := q.rows(ctx, tx, from, until, false)
		if err != nil {
			return err
		}
		for rows.Next() {
			var e ReviewEvent
			if err := rows.Scan(&e.Time, &e.Actor, &e.Protocol, &e.Site, &e.Object, &e.Outcome, &e.Reason); err != nil {
				rows.Close()
				return err
			}
			if err := emit(q.category, e); err != nil {
				rows.Close()
				return err
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
