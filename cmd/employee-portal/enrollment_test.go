package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
	bolt "go.etcd.io/bbolt"
	"halocta/internal/store"
)

func TestSCEPChallengeOnlyIssuesOnce(t *testing.T) {
	dir := t.TempDir()
	directory := filepath.Join(dir, "directory.json")
	if err := os.WriteFile(directory, []byte(`{"users":[{"username":"employee"}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := bolt.Open(filepath.Join(dir, "tickets"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p := &portal{ca: ca, key: key, directory: store.JSONFile{Path: directory}, db: db, slots: make(chan struct{}, 2)}
	secret := token()
	digest := sha256.Sum256([]byte(secret))
	value, err := json.Marshal(challenge{Owner: person{"employee", "local", "employee"}, Until: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucket([]byte("challenges"))
		if err != nil {
			return err
		}
		return b.Put(digest[:], value)
	}); err != nil {
		t.Fatal(err)
	}
	request := func(name string) []byte {
		client, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, ChallengePassword: secret}, client)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		msg, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, SignerCert: ca, SignerKey: key, Recipients: []*x509.Certificate{ca}})
		if err != nil {
			t.Fatal(err)
		}
		return msg.Raw
	}
	enroll := func(payload []byte) scep.PKIStatus {
		r := httptest.NewRequest("POST", "/employee/scep?operation=PKIOperation", bytes.NewReader(payload))
		w := httptest.NewRecorder()
		p.scep(w, r)
		msg, err := scep.ParsePKIMessage(w.Body.Bytes())
		if err != nil {
			t.Error(err)
			return ""
		}
		return msg.PKIStatus
	}
	if enroll(request("different-user")) != scep.FAILURE {
		t.Fatal("accepted wrong identity")
	}
	a, b := request("employee"), request("employee")
	status := make(chan scep.PKIStatus, 2)
	go func() { status <- enroll(a) }()
	go func() { status <- enroll(b) }()
	counts := map[scep.PKIStatus]int{}
	counts[<-status]++
	counts[<-status]++
	if counts[scep.SUCCESS] != 1 || counts[scep.FAILURE] != 1 {
		t.Fatalf("concurrent enrollment outcomes %v", counts)
	}
	if enroll(a) != scep.FAILURE {
		t.Fatal("accepted spent challenge")
	}
	// Revoke the certificate actually issued above through the employee routes.
	owner := person{"employee", "local", "employee"}
	var device deviceRecord
	if err := db.View(func(tx *bolt.Tx) error {
		v, err := loadInventory(tx, owner)
		if err == nil && len(v.Devices) == 1 {
			device = v.Devices[0]
		}
		return err
	}); err != nil || device.ID == "" {
		t.Fatalf("issued device unavailable: %v", err)
	}
	login := httptest.NewRecorder()
	if !p.issueSession(t.Context(), login, owner, false, 0) {
		t.Fatal("employee session unavailable")
	}
	req := httptest.NewRequest("POST", base+"api/devices/"+device.ID+"/revoke", nil)
	req.AddCookie(login.Result().Cookies()[0])
	handler := p.routes()
	list := func() *x509.RevocationList {
		t.Helper()
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", base+"issuer.crl", nil))
		l, err := x509.ParseRevocationList(w.Body.Bytes())
		if err != nil || l.CheckSignatureFrom(ca) != nil {
			t.Fatalf("invalid signed list, HTTP %d: %v", w.Code, err)
		}
		return l
	}
	if len(list().RevokedCertificateEntries) != 0 {
		t.Fatal("unexpected entry before revocation")
	}
	for range 2 {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != 204 {
			t.Fatalf("revoke: HTTP %d", w.Code)
		}
	}
	entries := list().RevokedCertificateEntries
	if len(entries) != 1 || entries[0].SerialNumber.Text(16) != device.ID {
		t.Fatal("issued certificate missing from signed CRL")
	}
}
