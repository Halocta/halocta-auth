package store

import (
	"context"
	"os"
	"testing"
	"time"

	"halocta/internal/model"
)

// TestPGProbeIsNotAFailure: the platform's test login is in the
// authentication log — it did happen — but it is nobody's failure. The
// dashboard's counts, the failure rates behind alerts and the report do
// not count it, and a query may leave it out.
func TestPGProbeIsNotAFailure(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skipf("set %s to run the PostgreSQL integration test", pgTestDSN)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer pg.Close()
	applySchema(t, ctx, pg)

	// One device: its user succeeds and fails as often, and the platform
	// has it send as many test logins.
	now := time.Now()
	var events []model.AuthEvent
	for range 4 {
		events = append(events,
			model.AuthEvent{Time: now, Node: "n1", Protocol: "tacacs", Username: "alice", NASIP: "10.0.0.1", Method: "ascii", Result: "success"},
			model.AuthEvent{Time: now, Node: "n1", Protocol: "tacacs", Username: "alice", NASIP: "10.0.0.1", Method: "ascii", Result: "invalid"},
			model.AuthEvent{Time: now, Node: "n1", Protocol: "tacacs", Username: model.ProbeUser, NASIP: "10.0.0.1", Method: "ascii", Result: "invalid"},
		)
	}
	if err := pg.WriteAuthLog(ctx, events); err != nil {
		t.Fatal(err)
	}

	// In the log it is, with everything else.
	all, err := pg.LookupAuthLog(ctx, AuthLogFilter{Limit: 100})
	if err != nil || len(all) != 12 {
		t.Fatalf("the log has %d events (want 12), err = %v", len(all), err)
	}
	failures, err := pg.LookupAuthLog(ctx, AuthLogFilter{Result: "failure", Limit: 100})
	if err != nil || len(failures) != 8 {
		t.Errorf("failures = %d (want 8 with the probes), err = %v", len(failures), err)
	}
	rest, err := pg.LookupAuthLog(ctx, AuthLogFilter{Result: "failure", NotUser: model.ProbeUser, Limit: 100})
	if err != nil || len(rest) != 4 {
		t.Errorf("failures without the probes = %d (want 4), err = %v", len(rest), err)
	}

	// Half of what is left fails, as it did.
	rates, err := pg.LookupNasFailRates(ctx)
	if err != nil || len(rates) != 1 || rates[0].Total != 8 || rates[0].Fails != 4 {
		t.Errorf("failure rates = %+v (want one device, 8 of which 4 failed), err = %v", rates, err)
	}
	st, err := pg.LoadStats(ctx)
	if err != nil || st.Authn24h != 8 || st.Failures24h != 4 {
		t.Errorf("24 hours: %d authentications, %d failures (want 8 and 4), err = %v", st.Authn24h, st.Failures24h, err)
	}
	var totalTacacs, totalRadius int
	for _, point := range st.Activity24h {
		totalTacacs += point.Tacacs
		totalRadius += point.Radius
	}
	if len(st.Activity24h) != 24 || totalTacacs != 8 || totalRadius != 0 || st.SuccessRate24h != 0.5 {
		t.Errorf("authentication trend: %d buckets, %d TACACS+, %d RADIUS, rate %v", len(st.Activity24h), totalTacacs, totalRadius, st.SuccessRate24h)
	}
	rep, err := pg.LoadReport(ctx, 24)
	if err != nil || rep.TotalAuths != 8 || rep.SuccessRate != 50 {
		t.Errorf("report: %d authentications, %v%% success (want 8 and 50), err = %v", rep.TotalAuths, rep.SuccessRate, err)
	}
	for _, f := range rep.TopFailures {
		if f.Username == model.ProbeUser {
			t.Errorf("the report names the probe among the failures: %+v", f)
		}
	}
}
