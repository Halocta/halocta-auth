package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

// Dashboard totals, the compliance preview, and exported evidence all refer
// to completed application decisions. Portal entry and test probes do not.
func TestPGSSOApplicationReview(t *testing.T) {
	pg, ctx := distTestStore(t)
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	check(pg.WriteAuthLog(ctx, []model.AuthEvent{
		{Time: now.Add(-time.Minute), Username: "amy", Protocol: "radius", Method: "pap", Result: "success"},
		{Time: now.Add(-time.Minute), Username: "helper", Protocol: "tacacs", Method: "ascii", Result: "invalid", NASIP: "192.0.2.7", Reason: "rejected"},
		{Time: now.Add(-time.Minute), Username: model.ProbeUser, Protocol: "radius", Method: "pap", Result: "invalid"},
	}))
	_, err := pg.pool.Exec(ctx, `INSERT INTO sso_runtime_audit(at,source,principal,username,action,result)
	SELECT now()-age,'review-fixture','internal-identifier',actor,operation,result
	FROM (VALUES
	(interval '1 minute','amy','SAML · calendar','success'),
	(interval '2 minutes','amy','OIDC · reports','denied'),
	(interval '3 minutes','guest','单点登录 · Old system','denied'),
	(interval '4 minutes',$1,'SAML · check','denied'),
	(interval '4 minutes','amy','员工门户登录','denied'),
	(interval '25 hours','guest','OIDC · old','denied')) AS events(age,actor,operation,result)`, model.ProbeUser)
	check(err)
	t.Cleanup(func() {
		if _, err := pg.pool.Exec(ctx, "DELETE FROM sso_runtime_audit WHERE source='review-fixture'"); err != nil {
			t.Error(err)
		}
	})
	check(pg.WriteAudit(ctx, AuditEntry{Username: "manager", Action: "sso.application.update", Detail: map[string]any{"client_id": "reports", "extra": "not-for-export"}}))
	stats, err := pg.LoadStats(ctx)
	check(err)
	if stats.Authn24h != 5 || stats.Failures24h != 3 {
		t.Fatalf("unexpected dashboard totals: %d / %d", stats.Failures24h, stats.Authn24h)
	}
	report, err := pg.LoadReport(ctx, 24)
	check(err)
	if report.TotalAuths != stats.Authn24h || report.SuccessRate != 40 || report.Failures.Total != stats.Failures24h {
		t.Errorf("report shows %d authentication attempts, %v%% success and %d failures", report.TotalAuths, report.SuccessRate, report.Failures.Total)
	}
	if len(report.TopUsers) != 3 || report.TopUsers[0] != (UserCount{Username: "amy", Count: 3, Success: 2}) || len(report.TopFailures) != 3 ||
		report.TopFailures[0] != (FailureEntry{Username: "amy", Result: "denied", Count: 1}) {
		t.Errorf("inconsistent per-account totals: %+v; %+v", report.TopUsers, report.TopFailures)
	}
	want := []MethodCount{{Method: "oidc", Count: 2}, {Method: "ascii", Count: 1}, {Method: "pap", Count: 1}, {Method: "saml", Count: 1}}
	if !slices.Equal(report.MethodDist, want) {
		t.Errorf("method distribution: %+v", report.MethodDist)
	}
	logs, err := pg.LookupAuthLog(ctx, AuthLogFilter{Protocol: "sso", Limit: 10, NotUser: model.ProbeUser, Result: "failure", From: report.From, To: report.Until})
	check(err)
	if len(logs) != 2 || logs[0].Application != "reports" || logs[1].Application != "Old system" {
		t.Fatal("unexpected SSO log projection")
	}
	if len(report.Failures.Events) == 3 {
		for i, ev := range report.Failures.Events[1:] {
			if ev.Protocol != "sso" || ev.Actor != logs[i].Username || ev.Object != logs[i].Application || ev.Reason != "" || ev.Site != "" {
				t.Errorf("unexpected failure evidence: %+v", ev)
			}
		}
	}
	if report.Administration.Total != 1 || len(report.Administration.Events) != 1 || report.Administration.Events[0].Object != "reports" || report.Administration.Events[0].Reason != "" {
		t.Errorf("application identity lost in review: %+v", report.Administration)
	}
	var evidence []ReviewEvent
	check(pg.ExportReview(ctx, report.From, report.Until, func(k string, event ReviewEvent) error {
		if k == "authentication_failure" {
			evidence = append(evidence, event)
		}
		return nil
	}))
	if len(evidence) != 3 || !slices.Equal(evidence, report.Failures.Events) {
		t.Error("failure evidence and report do not agree with dashboard")
	}
}

func TestPGSSORegistrationLifecycle(t *testing.T) {
	pg, ctx := distTestStore(t)
	// Before explicit protocol selection, an omitted protocol meant OIDC.
	app := model.SSOApplication{ID: "review-app", Name: "Reports", Enabled: true,
		Launch: "https://reports.example.test/", Redirects: []string{"https://reports.example.test/callback"}}
	oldHash, newHash := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := pg.SaveSSOApplication(ctx, app, oldHash); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := pg.pool.Exec(ctx, "DELETE FROM sso_applications WHERE id=$1", app.ID); err != nil {
			t.Error(err)
		}
	})
	if err := pg.SaveSSOApplication(ctx, app, newHash); !errors.Is(err, ErrSSOExists) {
		t.Fatalf("duplicate registration: %v", err)
	}
	checkActive := func(id, expectedHash string) {
		t.Helper()
		rows, err := pg.ActiveSSORegistrations(ctx, id)
		if err != nil || len(rows) != 1 || rows[0].ID != app.ID || rows[0].SecretHash != expectedHash {
			t.Fatalf("unexpected active registration for %q: %v", id, err)
		}
	}
	checkActive("", "")
	checkActive(app.ID, oldHash)
	app.Protocol = "saml"
	if err := pg.SaveSSOApplication(ctx, app, ""); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replaced OIDC registration with SAML: %v", err)
	}
	if err := pg.RotateSSOSecret(ctx, app.ID, newHash); err != nil {
		t.Fatal(err)
	}
	checkActive(app.ID, newHash)
	app.Protocol, app.Enabled = "oidc", false
	if err := pg.SaveSSOApplication(ctx, app, ""); err != nil {
		t.Fatal(err)
	}
	if active, err := pg.ActiveSSORegistrations(ctx, app.ID); err != nil || len(active) != 0 {
		t.Fatalf("disabled application still active: %v", err)
	}
	if rows, err := pg.SSOApplications(ctx); err != nil || len(rows) != 1 || rows[0].ID != app.ID || rows[0].Enabled {
		t.Fatalf("disabled registration missing in management list: %v", err)
	}
}
