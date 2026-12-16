package adminapi

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// A line-count regression in the self-extractor produces a successful download
// whose runtime always fails its checksum on the customer machine.
func TestNativeInstallerBindsPendingNodeAndPayload(t *testing.T) {
	_, db := newDistServer(t)
	s := NewServer(db, time.Hour, nil)
	dir := t.TempDir()
	payload := "test runtime\x00\r\n"
	testCA, _, _, err := issueCert("Control TLS", 30, true, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.NativeRelease = NativeRelease{Runtime: filepath.Join(dir, "runtime"), CA: filepath.Join(dir, "trust"), Management: "https://control.example.org"}
	if err := os.WriteFile(s.NativeRelease.Runtime, []byte(payload), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.NativeRelease.CA, []byte(asPEM("CERTIFICATE", testCA)), 0600); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	admin := login(t, ts, "admin", "password1")
	if code, _ := call(t, ts, "POST", "/v1/sites", admin, `{"name":"branch"}`); code != 201 {
		t.Fatal(code)
	}
	if code, _ := call(t, ts, "GET", "/v1/sites/branch/deployment-package", admin, ""); code != 404 {
		t.Fatalf("site without a node exposed a deployment package: HTTP %d", code)
	}
	code, response := call(t, ts, "POST", "/v1/nodes", admin, `{"id":"site-one","site":"branch","services":["radius"]}`)
	var reg struct {
		Token string `json:"enroll_token"`
	}
	if code != 201 || json.Unmarshal([]byte(response), &reg) != nil || reg.Token == "" {
		t.Fatal("node registration failed")
	}
	data := fmt.Sprintf(`{"enroll_token":%q}`, reg.Token)
	if code, _ := call(t, ts, "POST", "/v1/nodes/other/installer", admin, data); code != 409 {
		t.Fatal(code)
	}
	code, body := call(t, ts, "POST", "/v1/nodes/site-one/installer", admin, data)
	if code != 200 {
		t.Fatal(code)
	}
	header, _, ok := strings.Cut(body, payload)
	if !ok || !strings.Contains(header, "HALOCTA_ENROLL_TOKEN="+reg.Token) || !strings.Contains(header, "HALOCTA_SERVICES=radius") || !strings.Contains(header, "release='"+fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))+"'") {
		t.Fatal("incorrect enrollment or release metadata")
	}
	start := strings.Count(header, "\n") + 1
	if !strings.Contains(header, "tail -n +'"+strconv.Itoa(start)+"'") {
		t.Fatal("wrong binary offset")
	}
	const upgrade = `{"upgrade":true}`
	if code, _ := call(t, ts, "POST", "/v1/nodes/site-one/installer", admin, upgrade); code != 409 {
		t.Fatalf("pending node upgrade: %d", code)
	}
	if code, _ := call(t, ts, "POST", "/v1/node/installers/site-one", "", upgrade); code != 403 {
		t.Fatalf("unauthenticated upgrade: %d", code)
	}
	if code, _ := call(t, ts, "POST", "/v1/node/enroll", "", fmt.Sprintf(`{"enroll_token":%q,"services":["radius"]}`, reg.Token)); code != 200 {
		t.Fatal(code)
	}
	if code, _ := call(t, ts, "POST", "/v1/nodes/site-one/installer", admin, data); code != 409 {
		t.Fatal("enrolled token reused")
	}
	code, body = call(t, ts, "POST", "/v1/nodes/site-one/installer", admin, upgrade)
	if code != 200 || strings.Contains(body, reg.Token) || !strings.Contains(body, "if [[ 'true' == true ]]") {
		t.Fatal("expected upgrade bound to an existing installation without a registration secret")
	}
}
