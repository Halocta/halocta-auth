package store

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"halocta/internal/oui"
)

func (p *PG) OUIStatus(ctx context.Context) (oui.Status, error) {
	var s oui.Status
	err := p.pool.QueryRow(ctx, `SELECT automatic,interval_days,CASE WHEN automatic THEN next_run END,last_attempt,last_success,last_source,last_error,entries FROM oui_updates WHERE id`).Scan(&s.Automatic, &s.Days, &s.Next, &s.Attempt, &s.Success, &s.Source, &s.Error, &s.Entries)
	return s, err
}

func (p *PG) OUISchedule(ctx context.Context, automatic bool, days int) error {
	_, err := p.pool.Exec(ctx, `UPDATE oui_updates SET automatic=$1,interval_days=$2::integer,
 next_run=CASE WHEN last_error<>'' THEN coalesce(last_attempt,now())+interval '1 hour'
               ELSE coalesce(last_success + $2::integer * interval '1 day',now()) END
 WHERE id`, automatic, days)
	return err
}

// OUIRefresh holds a transaction-scoped advisory lock across acquisition and replacement.
// Readers continue to see the previous revision until the new revision commits.
func (p *PG) OUIRefresh(ctx context.Context, source string, load oui.Loader) error {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var acquired bool
	if err = tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(7359021249501)`).Scan(&acquired); err != nil {
		return err
	}
	if !acquired {
		return oui.ErrBusy
	}
	if source == "automatic" {
		var due bool
		if err = tx.QueryRow(ctx, `SELECT automatic AND next_run<=now() FROM oui_updates WHERE id`).Scan(&due); err != nil {
			return err
		}
		if !due {
			return oui.ErrNotDue
		}
	}
	entries, loadErr := load(ctx)
	if loadErr != nil {
		_, err = tx.Exec(ctx, `UPDATE oui_updates SET last_attempt=clock_timestamp(),last_error=$1,next_run=clock_timestamp()+interval '1 hour' WHERE id`, loadErr.Error())
		if err != nil {
			return err
		}
		return errors.Join(loadErr, tx.Commit(ctx))
	}
	if len(entries) == 0 {
		return errors.New("empty IEEE registry")
	}
	if _, err = tx.Exec(ctx, `CREATE TEMP TABLE oui_import (prefix text PRIMARY KEY,organization text NOT NULL) ON COMMIT DROP`); err != nil {
		return err
	}
	rows := make([][]any, 0, len(entries))
	for prefix, name := range entries {
		rows = append(rows, []any{prefix, name})
	}
	if _, err = tx.CopyFrom(ctx, pgx.Identifier{"oui_import"}, []string{"prefix", "organization"}, pgx.CopyFromRows(rows)); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO oui_prefixes SELECT * FROM oui_import ON CONFLICT(prefix) DO UPDATE SET organization=EXCLUDED.organization WHERE oui_prefixes.organization<>EXCLUDED.organization`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM oui_prefixes p WHERE NOT EXISTS(SELECT 1 FROM oui_import i WHERE i.prefix=p.prefix)`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE oui_updates SET last_success=clock_timestamp(),last_attempt=clock_timestamp(),last_source=$1,last_error='',entries=$2,next_run=clock_timestamp()+interval_days * interval '1 day' WHERE id`, source, len(entries)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (p *PG) OUIMatches(ctx context.Context, macs []string) (map[string]oui.Match, error) {
	result := make(map[string]oui.Match, len(macs))
	prefixes := map[string]bool{}
	for _, mac := range macs {
		candidates, kind := oui.Candidates(mac)
		result[mac] = oui.Match{Kind: kind}
		for _, prefix := range candidates {
			prefixes[prefix] = true
		}
	}
	if len(prefixes) == 0 {
		return result, nil
	}
	keys := make([]string, 0, len(prefixes))
	for prefix := range prefixes {
		keys = append(keys, prefix)
	}
	rows, err := p.pool.Query(ctx, `SELECT prefix,organization FROM oui_prefixes WHERE prefix=ANY($1::text[])`, keys)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	names := map[string]string{}
	for rows.Next() {
		var key, name string
		if err = rows.Scan(&key, &name); err != nil {
			return nil, err
		}
		names[key] = name
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, mac := range macs {
		candidates, _ := oui.Candidates(mac)
		for _, prefix := range candidates {
			if name, ok := names[prefix]; ok {
				result[mac] = oui.Match{Kind: "registered", Prefix: prefix, Organization: name}
				break
			}
		}
	}
	return result, nil
}
