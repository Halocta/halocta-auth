package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
	"halocta/internal/trial"
)

// Node registration and renewal use the same row lock. Count only after
// acquiring it, so concurrent registrations see each other's commits.
func readTrial(ctx context.Context, tx pgx.Tx, lock bool, replacement *string) (trial.Status, error) {
	q := "SELECT installation, license FROM public.halocta_trial WHERE singleton"
	if lock {
		q += " FOR UPDATE"
	}
	var id, raw string
	if err := tx.QueryRow(ctx, q).Scan(&id, &raw); err != nil {
		return trial.Status{}, fmt.Errorf("read trial: %w", err)
	}
	if replacement != nil {
		raw = *replacement
	}
	st, err := trial.Verify(raw, trial.PublicKey, id, time.Now())
	if replacement != nil && err != nil {
		return trial.Status{}, err
	}
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM nodes").Scan(&st.Nodes); err != nil {
		return trial.Status{}, err
	}
	return st, nil
}

func (p *PG) TrialStatus(ctx context.Context) (st trial.Status, err error) {
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var e error
		st, e = readTrial(ctx, tx, false, nil)
		return e
	})
	return
}

func (p *PG) ActivateTrial(ctx context.Context, raw string) (st trial.Status, err error) {
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var e error
		st, e = readTrial(ctx, tx, true, &raw)
		if e != nil {
			return e
		}
		if st.Nodes > st.Claims.MaxNodes {
			return trial.ErrCapacity
		}
		_, e = tx.Exec(ctx, "UPDATE public.halocta_trial SET license=$1 WHERE singleton", raw)
		return e
	})
	return
}

func permitNewNode(ctx context.Context, tx pgx.Tx) error {
	if !trial.Required {
		return nil
	}
	st, err := readTrial(ctx, tx, true, nil)
	if err != nil {
		return err
	}
	return st.CheckGrowth(true)
}

// Allow edits and restoration of already registered devices even after
// expiry. Check new names (including child addresses) under configWriteLock
// before an import deletes any rows.
func permitDevices(ctx context.Context, tx pgx.Tx, devices []model.Device) error {
	if !trial.Required || len(devices) == 0 {
		return nil
	}
	names := make([]string, len(devices))
	for i, d := range devices {
		names[i] = d.Name
	}
	var adds bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM unnest($1::text[]) AS incoming(name)
     WHERE NOT EXISTS (SELECT FROM devices d WHERE d.name=incoming.name))`, names).Scan(&adds); err != nil {
		return err
	}
	if !adds {
		return nil
	}
	st, err := readTrial(ctx, tx, true, nil)
	if err != nil {
		return err
	}
	return st.CheckGrowth(false)
}
