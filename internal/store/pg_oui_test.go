package store

import (
	"context"
	"errors"
	"os"
	"halocta/internal/oui"
	"testing"
	"time"
)

func TestOUIAtomicRefresh(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)
	before, err := pg.ConfigVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	load := func(context.Context) (map[string]string, error) {
		return map[string]string{"00000C": "Large", "00000CA": "Medium", "00000CAAA": "Small"}, nil
	}
	refresh := func(source string, job oui.Loader) error { return pg.OUIRefresh(ctx, source, job) }
	if err := refresh("manual", func(inner context.Context) (map[string]string, error) {
		if err := refresh("import", load); !errors.Is(err, oui.ErrBusy) {
			t.Errorf("overlap got %v", err)
		}
		return load(inner)
	}); err != nil {
		t.Fatal(err)
	}
	if err := refresh("automatic", load); !errors.Is(err, oui.ErrNotDue) {
		t.Fatalf("premature automatic refresh: %v", err)
	}
	failed := errors.New("incomplete download")
	if err := refresh("import", func(context.Context) (map[string]string, error) { return nil, failed }); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	macs := []string{"00:00:0c:aa:a0:00", "00:00:0c:a0:00:00", "00:00:0c:10:00:00", "02:00:0c:aa:a0:00", "01:00:0c:aa:a0:00"}
	matches, err := pg.OUIMatches(ctx, macs)
	if err != nil {
		t.Fatal(err)
	}
	if matches[macs[0]].Organization != "Small" || matches[macs[1]].Organization != "Medium" || matches[macs[2]].Organization != "Large" || matches[macs[3]].Kind != "local" || matches[macs[4]].Kind != "multicast" {
		t.Fatal(matches)
	}
	st, err := pg.OUIStatus(ctx)
	if err != nil || st.Source != "manual" || st.Error != failed.Error() || st.Entries != 3 || st.Next == nil {
		t.Fatal(st, err)
	}
	if err = pg.OUISchedule(ctx, false, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = pg.pool.Exec(ctx, "UPDATE oui_updates SET next_run=now()"); err != nil {
		t.Fatal(err)
	}
	if err = refresh("automatic", load); !errors.Is(err, oui.ErrNotDue) {
		t.Fatal(err)
	}
	if _, err = pg.pool.Exec(ctx, "UPDATE oui_updates SET automatic=true"); err != nil {
		t.Fatal(err)
	}
	if err = refresh("automatic", func(context.Context) (map[string]string, error) { return map[string]string{"00000C": "Renamed"}, nil }); err != nil {
		t.Fatal(err)
	}
	matches, err = pg.OUIMatches(ctx, macs[:1])
	if err != nil || matches[macs[0]].Organization != "Renamed" {
		t.Fatal(matches, err)
	}
	after, err := pg.ConfigVersion(ctx)
	if err != nil || before != after {
		t.Fatal("unexpected authentication config change", before, after, err)
	}
}
