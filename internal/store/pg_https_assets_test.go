package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPGHTTPSAssetMigrationAndRenewal(t *testing.T) {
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
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := p.pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Populate records exactly as they appeared before the new schema. One
	// service selected the first issuance even after its successor existed.
	exec(`DROP TRIGGER signed_https_version ON certificate_requests;
        DROP TRIGGER legacy_https_binding ON https_services;
        INSERT INTO admin_accounts(username,password_hash) VALUES('qa-owner','unused');
        INSERT INTO certificates(name,type,cert_pem,not_after) VALUES('qa-ca','ca','root',now()+interval '1 year');
        INSERT INTO certificate_templates(name,revision,profile) VALUES('web',1,
          '{"scenario":"https","issuer":"qa-ca","autoRenew":true,"renew":5}');
        INSERT INTO certificate_requests(id,requester,owner_name,template_name,revision,issuer_digest,draft,csr,state,certificate,cert_pem,chain_pem,service_key)
          SELECT id,'qa-owner','qa-owner','web',1,'root','{"kind":"https","holdKey":true}','csr','issued',
                jsonb_build_object('fingerprint',id,'end',now()+interval '1 day'),id,'chain','ENC1:key'
          FROM (VALUES ('qa-first'),('REN-'||md5('qa-first'))) ids(id);
        INSERT INTO https_services(name,generation,request_id,key_blob) VALUES('qa-old',5,'qa-first','ENC1:key'),
             ('qa-current',9,'REN-'||md5('qa-first'),'ENC1:key');
        INSERT INTO https_service_members(service,node,verify_name) VALUES('qa-old','a','old.test'),('qa-current','b','current.test');`)
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "postgres", "schema.sql"))
	if err != nil {
		t.Fatal(err)
	}
	exec(string(raw))
	check := func(wantCurrentVersion int, wantGeneration int64) string {
		t.Helper()
		old, _, err := p.HTTPSCertificateChoices(ctx, "qa-old")
		if err != nil || old.CurrentCertificateID == "" || old.CurrentVersion != 1 || old.Generation != 5 {
			t.Fatalf("original issuance binding %+v: %v", old, err)
		}
		on, choices, err := p.HTTPSCertificateChoices(ctx, "qa-current")
		if err != nil || on.CurrentCertificateID != old.CurrentCertificateID || on.CurrentVersion != wantCurrentVersion || on.Generation != wantGeneration || len(choices) != 1 || choices[0].ID != on.CurrentCertificateID {
			t.Fatalf("successor binding %+v, %d choices: %v", on, len(choices), err)
		}
		plan, err := p.HTTPSPlan(ctx, "qa-old", "a", "old.test", -1)
		if err != nil || plan.Chain != "qa-firstchain" || plan.KeyBlob != "ENC1:key" {
			t.Fatalf("original material changed: %v", err)
		}
		return old.CurrentCertificateID
	}
	id := check(2, 9)
	exec(string(raw))
	if check(2, 9) != id {
		t.Fatal("schema replay changed asset identity")
	}
	state, _, err := p.HTTPSCertificateChoices(ctx, "qa-current")
	if err != nil {
		t.Fatal(err)
	}
	err = p.RenewHTTPS(ctx, state.CurrentRequestID, func(r *EnrollmentRecord, _ EnrollmentProfile, _, _ string) error {
		r.CertPEM = "latest"
		r.Certificate = []byte(`{"fingerprint":"third"}`)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if check(3, 10) != id {
		t.Fatal("renewal changed asset identity")
	}
	plan, err := p.HTTPSPlan(ctx, "qa-current", "b", "current.test", -1)
	if err != nil || plan.Chain != "latestchain" || plan.KeyBlob != "ENC1:key" {
		t.Fatalf("renewed material unavailable: %v", err)
	}
	exec(`UPDATE certificate_requests SET certificate=certificate||'{"status":"revoked"}' WHERE certificate->>'fingerprint'='third'`)
	exec(`DELETE FROM certificate_requests WHERE certificate->>'fingerprint'='third'`)
	current, candidates, err := p.HTTPSCertificateChoices(ctx, "qa-current")
	if err != nil || current.CurrentCertificateID != id || current.CurrentRequestID != "" || len(candidates) != 0 {
		t.Fatalf("lost binding or revocation after deleting provenance: %+v, %v", current, err)
	}
	plan, err = p.HTTPSPlan(ctx, "qa-current", "b", "current.test", -1)
	if err != nil || plan.Fingerprint != "third" {
		t.Fatalf("lost configured material: %v", err)
	}
}

func TestPGExternalHTTPSAssetCustody(t *testing.T) {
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
	record := CertRecord{Name: "first SAN", Type: "https", CertPEM: "leaf", Subject: "subject", Issuer: "issuer", NotAfter: time.Now().Add(time.Hour)}
	if err = p.RecordServiceCertificate(ctx, record); err != nil {
		t.Fatal(err)
	}
	record.Name = "another SAN"
	cert := HTTPSIssuedCertificate{Leaf: "leaf", Fingerprint: "QA", Chain: "chain", Root: "root"}
	reg := func(key string, want bool) {
		t.Helper()
		managed, err := p.RecordExternalHTTPSCertificate(ctx, record, cert, key, "ops")
		if err != nil || managed != want {
			t.Fatalf("custody %v: %v", managed, err)
		}
	}
	get := func() (HTTPSBinding, []HTTPSIssuedCertificate) {
		t.Helper()
		s, choices, err := p.HTTPSCertificateChoices(ctx, "front")
		if err != nil {
			t.Fatal(err)
		}
		return s, choices
	}
	_, err = p.HTTPSPlan(ctx, "front", "a", "front.test", 0)
	if err != nil {
		t.Fatal(err)
	}
	reg("", false)
	if _, choices := get(); len(choices) != 0 {
		t.Fatal("public-only certificate selectable")
	}
	reg("ENC1:key", true)
	reg("", true)
	reg("ENC1:another-encryption-of-same-key", true)
	_, choices := get()
	if len(choices) != 1 || choices[0].Source != "external" || choices[0].RequestID != "" || choices[0].Root != "root" || !choices[0].HasKey {
		t.Fatalf("choices %+v", choices)
	}
	id := choices[0].ID
	if _, err = p.AssignHTTPSCertificate(ctx, "front", id, "ops", 0, func(_ HTTPSBinding, _ HTTPSIssuedCertificate, key string) (string, error) { return key, nil }); err != nil {
		t.Fatal(err)
	}
	state, _ := get()
	if state.CurrentRequestID != "" || state.CurrentCertificateID != id {
		t.Fatalf("external binding %+v", state)
	}
	plan, err := p.HTTPSPlan(ctx, "front", "a", "front.test", -1)
	if err != nil || plan.Chain != "leafchain" || plan.KeyBlob != "ENC1:key" {
		t.Fatalf("wrong external plan: %v", err)
	}
	info, err := p.HTTPSCertificateAssets(ctx)
	if err != nil || len(info["external:QA"].Services) != 1 || info["external:QA"].Services[0] != "front" {
		t.Fatalf("usage %+v: %v", info, err)
	}
	all, err := p.ListCerts(ctx)
	if err != nil || len(all) != 1 || all[0].Name != "first SAN" {
		t.Fatalf("legacy record duplicated: %+v, %v", all, err)
	}
	if err = p.DeleteCert(ctx, "first SAN"); !errors.Is(err, ErrCertificateInUse) {
		t.Fatalf("bound certificate removal: %v", err)
	}
	if err = p.UpsertCert(ctx, CertRecord{Name: "first SAN", Type: "ca", CertPEM: "invalid"}); !errors.Is(err, ErrEnrollmentConflict) {
		t.Fatalf("bound certificate overwrite: %v", err)
	}
}
