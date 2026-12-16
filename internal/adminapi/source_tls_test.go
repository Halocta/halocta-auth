package adminapi

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"halocta/internal/identity"
	"halocta/internal/model"
)

func TestDirectoryCAInput(t *testing.T) {
	ts, ms, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	const path = "/v1/identity-sources"
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}))
	src := model.IdentitySource{Name: "office", Type: "ldap", URL: "ldaps://example.test"}
	for _, public := range []string{"", ca, ca + ca} {
		src.CACert = public
		b, _ := json.Marshal(src)
		if code, _ := call(t, ts, "POST", path, token, string(b)); code != 201 || ms.cfg.IdentitySources[0].CACert != public {
			t.Fatalf("public certificate input = %d", code)
		}
	}
	before := ms.version
	for _, label := range []string{"PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "OPENSSH PRIVATE KEY"} {
		src.CACert = ca + "-----BEGIN " + label + "-----\nfixture-sensitive-input"
		b, _ := json.Marshal(src)
		for _, route := range []struct{ method, url string }{{"POST", path}, {"PUT", path + "/office"}, {"POST", path + "/test"}} {
			code, body := call(t, ts, route.method, route.url, token, string(b))
			if code != 400 || !strings.Contains(body, "private key") || strings.Contains(body, "fixture-sensitive-input") || strings.Contains(body, "-----BEGIN") {
				t.Fatalf("%s %s returned %d or echoed input", route.method, route.url, code)
			}
		}
	}
	backup, _ := json.Marshal(map[string]any{"config": model.Config{
		Users: []model.User{{Username: "fixture"}}, IdentitySources: []model.IdentitySource{src},
	}})
	code, body := call(t, ts, "POST", "/v1/import", token, string(backup))
	if code != 400 || !strings.Contains(body, "private key") || strings.Contains(body, "fixture-sensitive-input") {
		t.Fatalf("private key in source backup returned %d or echoed input", code)
	}
	if ms.version != before || ms.cfg.IdentitySources[0].CACert != ca+ca {
		t.Fatal("key input persisted")
	}
}

func serveProbeTLS(raw net.Conn, cfg *tls.Config, startTLS bool) error {
	defer raw.Close()
	raw.SetDeadline(time.Now().Add(4 * time.Second))
	if startTLS {
		req, err := ber.ReadPacket(raw)
		if err != nil || len(req.Children) != 2 || req.Children[1].Tag != ldap.ApplicationExtendedRequest {
			return fmt.Errorf("expected StartTLS extended request: %v", err)
		}
		resp := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationExtendedResponse, nil, "")
		resp.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
		for i := 0; i < 2; i++ {
			resp.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		}
		msg := ber.NewSequence("")
		msg.AppendChild(req.Children[0])
		msg.AppendChild(resp)
		if _, err = raw.Write(msg.Bytes()); err != nil {
			return err
		}
	}
	conn := tls.Server(raw, cfg)
	if err := conn.Handshake(); err != nil {
		return err
	}
	var b [1]byte
	if n, err := conn.Read(b[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("expected close after handshake, received %d bytes: %v", n, err)
	}
	return nil
}

func TestDirectoryTransportOnlyAPI(t *testing.T) {
	ts, _, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}))
	const path = "/v1/identity-sources/test"
	for _, transport := range []string{"LDAPS", "StartTLS"} {
		t.Run(transport, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan error, 1)
			go func() {
				raw, err := ln.Accept()
				if err != nil {
					done <- err
					return
				}
				done <- serveProbeTLS(raw, &tls.Config{Certificates: cert.TLS.Certificates, MinVersion: tls.VersionTLS12}, transport == "StartTLS")
			}()
			scheme := "ldaps://"
			if transport == "StartTLS" {
				scheme = "ldap://"
			}
			endpoint := scheme + ln.Addr().String()
			bodyFields := map[string]any{"transport_only": true, "type": "ad", "url": endpoint, "start_tls": transport == "StartTLS", "ca_cert": ca}
			if transport == "LDAPS" {
				bodyFields["url"] = "ldap://127.0.0.1:1"
				bodyFields["servers"] = []model.IdentityServer{{Name: "secure", URL: endpoint}}
				bodyFields["allow_insecure_bind"] = true // ignored legacy client value
			}
			input, _ := json.Marshal(bodyFields)
			code, body := call(t, ts, "POST", path, token, string(input))
			var result struct {
				OK    bool
				TLS   identity.DirectoryTLSInfo
				Steps []identity.Step
			}
			if err = json.Unmarshal([]byte(body), &result); err != nil || code != 200 || !result.OK || len(result.Steps) != 1 || !result.Steps[0].OK || result.TLS.Endpoint != endpoint || result.TLS.Transport != transport || result.TLS.Subject == "" || !strings.HasPrefix(result.TLS.Version, "TLS ") || !result.TLS.ExpiresAt.Equal(cert.Certificate().NotAfter) {
				t.Fatalf("handshake = %d %s", code, body)
			}
			if err = <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
	untrusted, _ := json.Marshal(map[string]any{"transport_only": true, "url": "ldaps://" + cert.Listener.Addr().String()})
	code, body := call(t, ts, "POST", path, token, string(untrusted))
	if code != 200 || !strings.Contains(body, `"ok":false`) || !strings.Contains(body, "certificate signed by unknown authority") {
		t.Fatalf("untrusted connection = %d %s", code, body)
	}
	for _, bad := range []string{`{"transport_only":true,"url":"ldap://example.test"}`, `{"transport_only":true,"url":"ldaps://example.test","bind_password":"unused"}`, `{"transport_only":true,"url":"ldaps://example.test","test_username":"unused"}`} {
		if code, _ := call(t, ts, "POST", path, token, bad); code != 400 {
			t.Fatalf("invalid TLS-only input returned %d", code)
		}
	}
}

func TestPlainDraftDoesNotReuseStoredPassword(t *testing.T) {
	ts, db, _ := testServer(t)
	token := login(t, ts, "admin", "password1")
	db.cfg.IdentitySources = []model.IdentitySource{{Name: "office", Type: "ad", URL: "ldap://127.0.0.1:1", BindDN: "CN=service", BindPassword: "saved-fixture"}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		var b [1]byte
		n, err := c.Read(b[:])
		if n != 0 || err != io.EOF {
			done <- fmt.Errorf("LDAP data sent or connection not closed: %d bytes", n)
			return
		}
		done <- nil
	}()
	draft := model.IdentitySource{Name: "office", Type: "ad", URL: "ldap://" + ln.Addr().String(), BindDN: "CN=service"}
	body, _ := json.Marshal(draft)
	code, result := call(t, ts, "POST", "/v1/identity-sources/test", token, string(body))
	if code != 200 || !strings.Contains(result, "service bind") || !strings.Contains(result, `"ok":false`) {
		t.Fatalf("unexpected draft result: %d %s", code, result)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
