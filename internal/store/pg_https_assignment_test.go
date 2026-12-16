package store

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"
)

func TestPGHTTPSCertificateAssignment(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	p, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	applySchema(t, ctx, p)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := p.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(e)
		}
	}
	const svc = "qa-managed-https"
	const sibling = "qa-second-https"
	const profile = "qa-https-binding"
	_, err = p.HTTPSPlan(ctx, svc, "node-a", "portal.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.HTTPSPlan(ctx, svc, "node-b", "192.0.2.1", 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.HTTPSPlan(ctx, sibling, "node-c", "portal.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	exec("INSERT INTO certificate_templates(name,revision,profile) VALUES($1,1,'{}')", profile)
	request := func(id, delivery string, held bool) EnrollmentRecord {
		draft, _ := json.Marshal(map[string]any{"kind": "https", "holdKey": held, "delivery": delivery})
		return EnrollmentRecord{ID: id, Owner: "ops", Requester: "ops", Template: profile, Revision: 1, Draft: draft, CSR: "public", Delivery: delivery, HoldKey: held}
	}
	submit := func(id, delivery string, held bool) {
		t.Helper()
		r := request(id, delivery, held)
		if err := p.PrepareEnrollment(ctx, id, "ops", "ops", EnrollmentProfile{Name: profile, Revision: 1}, delivery, "ENC1:"+id); err != nil {
			t.Fatal(err)
		}
		if err := p.SubmitEnrollment(ctx, &r, id); err != nil {
			t.Fatal(err)
		}
		// A retry must also accept the version captured server-side on first submission.
		if err := p.SubmitEnrollment(ctx, &r, id); err != nil {
			t.Fatal(err)
		}
	}
	decide := func(id, state string) {
		t.Helper()
		err := p.DecideEnrollment(ctx, id, func(r *EnrollmentRecord, _ EnrollmentProfile, _, _ string) error {
			r.State = state
			if state == "issued" {
				r.CertPEM = "leaf-" + id
				r.ChainPEM = "chain"
				r.Certificate = []byte(`{"fingerprint":"test"}`)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	submit("qa-pending", svc, false)
	submit("qa-held", "", true)
	decide("qa-held", "issued")
	submit("qa-other-held", "", true)
	decide("qa-other-held", "issued")
	r := request("qa-custody-mismatch", "", false)
	if err = p.PrepareEnrollment(ctx, r.ID, "ops", "ops", EnrollmentProfile{Name: profile, Revision: 1}, "", "ENC1:held"); err != nil {
		t.Fatal(err)
	}
	if err = p.SubmitEnrollment(ctx, &r, r.ID); !errors.Is(err, ErrEnrollmentConflict) {
		t.Fatalf("accepted change of custody: %v", err)
	}
	r = request("qa-manual", "", false)
	if err = p.SubmitEnrollment(ctx, &r, ""); err != nil {
		t.Fatal(err)
	}
	decide(r.ID, "issued")
	submit("qa-refused", "", true)
	decide("qa-refused", "rejected")
	var refusedKey string
	if err = p.pool.QueryRow(ctx, "SELECT service_key FROM certificate_requests WHERE id='qa-refused'").Scan(&refusedKey); err != nil || refusedKey != "" {
		t.Fatalf("rejected request retained key: %v", err)
	}
	state, records, err := p.HTTPSCertificateChoices(ctx, svc)
	if err != nil || state.Generation != 0 || state.CurrentRequestID != "" || len(state.Names) != 2 || len(records) != 3 {
		t.Fatalf("choices: state=%+v, rows=%d, error=%v", state, len(records), err)
	}
	keyFlags := map[string]bool{}
	for _, v := range records {
		keyFlags[v.RequestID] = v.HasKey
	}
	if !keyFlags["qa-held"] || !keyFlags["qa-other-held"] || keyFlags["qa-manual"] {
		t.Fatal("incorrect key custody")
	}
	protect := func(_ HTTPSBinding, rec HTTPSIssuedCertificate, key string) (string, error) {
		if rec.RequestID == "qa-manual" && key == "" {
			return "ENC1:manual", nil
		}
		if key == "" {
			return "", errors.New("missing protected key")
		}
		return key, nil
	}
	assign := func(id string, gen int64) (int64, error) {
		return p.AssignHTTPSCertificate(ctx, svc, id, "ops", gen, protect)
	}
	g, err := assign("qa-held", 0)
	if err != nil || g != 1 {
		t.Fatalf("apply: %d %v", g, err)
	}
	g, err = assign("qa-held", 0)
	if err != nil || g != 1 {
		t.Fatalf("repeat: %d %v", g, err)
	}
	if _, err = assign("qa-other-held", 0); !errors.Is(err, ErrEnrollmentConflict) {
		t.Fatalf("stale apply: %v", err)
	}
	decide("qa-pending", "issued") // started before explicit binding; never replace it
	plan, err := p.HTTPSPlan(ctx, svc, "node-a", "portal.test", -1)
	if err != nil || plan.Generation != 1 || plan.KeyBlob != "ENC1:qa-held" || plan.Chain != "leaf-qa-heldchain" {
		t.Fatalf("unexpected published plan: %v", err)
	}
	_, other, err := p.HTTPSCertificateChoices(ctx, sibling)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range other {
		if v.RequestID == "qa-pending" {
			t.Fatal("legacy service-specific key crossed the service boundary")
		}
	}
	if _, err = p.AssignHTTPSCertificate(ctx, svc, "qa-other-held", "ops", 1, func(HTTPSBinding, HTTPSIssuedCertificate, string) (string, error) {
		return "", errors.New("mismatched key")
	}); err == nil {
		t.Fatal("validation callback ignored")
	}
	done := make(chan error, 2)
	for _, id := range []string{"qa-manual", "qa-other-held"} {
		go func(id string) { _, e := assign(id, 1); done <- e }(id)
	}
	a, b := <-done, <-done
	if !((a == nil && errors.Is(b, ErrEnrollmentConflict)) || (b == nil && errors.Is(a, ErrEnrollmentConflict))) {
		t.Fatalf("concurrent apply: %v %v", a, b)
	}
	// Reading a plan is not an observation. After a hostname change the old
	// report cannot be reused, including a late report from the prior listener.
	report := func(name string) error {
		return p.HTTPSReport(ctx, svc, "node-a", name, 1, "observed", "applied", nil, "subject", "issuer", 443)
	}
	if err = report("portal.test"); err != nil {
		t.Fatal(err)
	}
	last := time.Now().Add(-time.Hour).Truncate(time.Second)
	exec("UPDATE https_service_members SET seen_at=$1 WHERE service=$2 AND node='node-a'", last, svc)
	if _, err = p.HTTPSPlan(ctx, svc, "node-a", "portal.test", 1); err != nil {
		t.Fatal(err)
	}
	var observed string
	var seen time.Time
	observedRow := func() {
		t.Helper()
		if err := p.pool.QueryRow(ctx, "SELECT observed,seen_at FROM https_service_members WHERE service=$1 AND node='node-a'", svc).Scan(&observed, &seen); err != nil {
			t.Fatal(err)
		}
	}
	observedRow()
	if !last.Equal(seen) || observed != "observed" {
		t.Fatal("reading the plan refreshed or erased the last observation")
	}
	if _, err = p.HTTPSPlan(ctx, svc, "node-a", "changed.test", -1); err != nil {
		t.Fatal(err)
	}
	if err = report("portal.test"); !errors.Is(err, ErrEnrollmentConflict) {
		t.Fatalf("late report accepted: %v", err)
	}
	observedRow()
	if !last.Equal(seen) || observed != "" {
		t.Fatal("new hostname inherited old observation")
	}
	if err = report("changed.test"); err != nil {
		t.Fatal(err)
	}
	observedRow()
	if !seen.After(last) || observed != "observed" {
		t.Fatal("new report not recorded")
	}
	var audits int
	if err = p.pool.QueryRow(ctx, "SELECT count(*) FROM admin_audit WHERE action='certificate.service.assign' AND detail->>'service'=$1", svc).Scan(&audits); err != nil || audits != 2 {
		t.Fatalf("audit rows: %d %v", audits, err)
	}
}
