package adminapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"halocta/internal/store"
)

type httpsAssetTestStore struct {
	*memStore
	record store.CertRecord
	cert   store.HTTPSIssuedCertificate
	blob   string
}

func (m *httpsAssetTestStore) RecordExternalHTTPSCertificate(_ context.Context, c store.CertRecord, cert store.HTTPSIssuedCertificate, protected, _ string) (bool, error) {
	m.record, m.cert = c, cert
	if protected != "" {
		m.blob = protected
	}
	return m.blob != "", nil
}
func (m *httpsAssetTestStore) HTTPSCertificateAssets(context.Context) (map[string]store.HTTPSAssetMetadata, error) {
	return nil, nil
}
func (m *httpsAssetTestStore) HTTPSCertificateChoices(context.Context, string) (store.HTTPSBinding, []store.HTTPSIssuedCertificate, error) {
	return store.HTTPSBinding{Names: []string{"portal.example.test"}}, []store.HTTPSIssuedCertificate{m.cert}, nil
}
func (m *httpsAssetTestStore) AssignHTTPSCertificate(ctx context.Context, service, id, actor string, generation int64, protect func(store.HTTPSBinding, store.HTTPSIssuedCertificate, string) (string, error)) (int64, error) {
	state, _, _ := m.HTTPSCertificateChoices(ctx, service)
	_, err := protect(state, m.cert, m.blob)
	return generation + 1, err
}

func TestExternalHTTPSCertificateCustodyAndAssignment(t *testing.T) {
	_, key, ca, err := issueCert("private root", 30, true, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, private, leaf, err := issueCert("portal.example.test", 7, false, []string{"portal.example.test"}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	db := &httpsAssetTestStore{memStore: newMemStore(t)}
	s := &Server{Store: db, PKIPassphrase: "test-protection"}
	pub := asPEM("CERTIFICATE", leaf.Raw)
	root := asPEM("CERTIFICATE", ca.Raw)
	keyPEM := asPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(private))
	fp := fingerprint(leaf.Raw)
	call := func(h enrollmentHandler, body map[string]any) (string, error) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("POST", "/", bytes.NewReader(raw))
		req = req.WithContext(context.WithValue(req.Context(), roleKey, "admin"))
		out := httptest.NewRecorder()
		err = h(out, req, nil)
		return out.Body.String(), err
	}
	body := map[string]any{"host": "portal.example.test", "chain": pub, "mode": "register"}
	if _, err := call(s.importServiceCertificate, body); err != nil || db.blob != "" || db.record.CertPEM != pub || db.record.KeyPEM != "" {
		t.Fatalf("public registration err=%v", err)
	}
	body["key"] = keyPEM
	if _, err := call(s.importServiceCertificate, body); err == nil {
		t.Fatal("public-only mode accepted a private key")
	}
	body["mode"] = "manage"
	if _, err := call(s.importServiceCertificate, body); err == nil {
		t.Fatal("untrusted enterprise CA accepted without explicit anchor")
	}
	body["root"] = root
	body["key"] = asPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key))
	if _, err := call(s.importServiceCertificate, body); err == nil {
		t.Fatal("key mismatch accepted")
	}
	body["key"] = keyPEM
	out, err := call(s.importServiceCertificate, body)
	if err != nil || strings.Contains(out, "PRIVATE KEY") || !strings.Contains(out, `"managed":true`) || !strings.HasPrefix(db.blob, "ENC1:") {
		t.Fatalf("managed registration err=%v", err)
	}
	unsealed, err := decryptKey(s.PKIPassphrase, db.blob)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tls.X509KeyPair([]byte(db.cert.Leaf), []byte(unsealed)); err != nil {
		t.Fatal(err)
	}
	if db.cert.Chain != root || db.cert.Fingerprint != fp {
		t.Fatal("missing verified direct issuer or leaf fingerprint")
	}
	assign := map[string]any{"service": "portal", "assetId": db.cert.ID, "expectedFingerprint": fp, "expectedGeneration": 0}
	if _, err = call(s.assignHTTPSCertificate, assign); err != nil {
		t.Fatal(err)
	}
	assign["expectedFingerprint"] = strings.Repeat("0", 64)
	if _, err = call(s.assignHTTPSCertificate, assign); !errors.Is(err, store.ErrEnrollmentConflict) {
		t.Fatalf("stale version accepted: %v", err)
	}
	assign["expectedFingerprint"] = fp
	db.blob = ""
	if _, err = call(s.assignHTTPSCertificate, assign); err == nil {
		t.Fatal("public entry accepted for assignment")
	}
	db.cert.Root = ""
	if _, err = eligibleHTTPSCertificate(db.cert, []string{"portal.example.test"}, newInventoryCRLs("")); err == nil {
		t.Fatal("intermediate incorrectly treated as system trust anchor")
	}
}
