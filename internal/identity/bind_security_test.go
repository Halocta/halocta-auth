package identity

import (
	"context"
	"crypto/tls"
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

	"halocta/internal/model"
)

func TestDirectoryBindRequiresVerifiedTLS(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	conn := directoryConn{Conn: ldap.NewConn(client, false)}
	if err := conn.bind("fixture-user", "fixture-password"); err == nil {
		t.Fatal("cleartext bind accepted")
	}
}

// Reply to a synthetic service or user bind and one directory search.
// The entry supplies both identity and group attributes for the different pickers.
func serveDirectoryFixture(c net.Conn) error {
	defer c.Close()
	c.SetDeadline(time.Now().Add(4 * time.Second))
	for {
		request, err := ber.ReadPacket(c)
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		send := func(op *ber.Packet) error {
			reply := ber.NewSequence("")
			reply.AppendChild(request.Children[0])
			reply.AppendChild(op)
			_, err := c.Write(reply.Bytes())
			return err
		}
		octet := func(s string) *ber.Packet {
			return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, s, "")
		}
		var tag ber.Tag
		switch request.Children[1].Tag {
		case ldap.ApplicationBindRequest:
			tag = ldap.ApplicationBindResponse
		case ldap.ApplicationSearchRequest:
			entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
			entry.AppendChild(octet("CN=Fixture,DC=example"))
			attrs := ber.NewSequence("")
			for name, value := range map[string]string{"sAMAccountName": "fixture", "memberOf": "CN=Team,DC=example"} {
				attr := ber.NewSequence("")
				attr.AppendChild(octet(name))
				values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
				values.AppendChild(octet(value))
				attr.AppendChild(values)
				attrs.AppendChild(attr)
			}
			entry.AppendChild(attrs)
			if err := send(entry); err != nil {
				return err
			}
			tag = ldap.ApplicationSearchResultDone
		default:
			return fmt.Errorf("unexpected request %d", request.Children[1].Tag)
		}
		success := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
		success.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
		success.AppendChild(octet(""))
		success.AppendChild(octet(""))
		if err := send(success); err != nil {
			return err
		}
	}
}

func TestEndpointDirectoryFallbackAndBindings(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveDirectoryFixture(c)
		}
	}()
	unavailable, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	primary := "ldap://" + unavailable.Addr().String()
	unavailable.Close()
	standby := "ldap://" + ln.Addr().String()
	src := model.IdentitySource{
		Type: "ad", URL: primary, BaseDN: "DC=example", BindDN: "CN=service", BindPassword: "fixture",
		Servers: []model.IdentityServer{{Name: "standby", URL: standby}},
	}
	ctx := context.Background()
	steps := Diagnose(ctx, src, "fixture", "fixture")
	if len(steps) != 4 || !steps[3].OK || !strings.Contains(steps[0].Detail, standby+" (plain)") {
		t.Fatalf("unexpected diagnosis: %+v", steps)
	}
	directory := NewLDAP(src)
	users, err := directory.SearchUsers(ctx, "fi", 4)
	if err != nil || len(users) != 1 || users[0].Username != "fixture" {
		t.Fatalf("users = %+v, error = %v", users, err)
	}
	groups, _, err := directory.SearchADGroups(ctx, "")
	if err != nil || len(groups) != 1 || groups[0].Name != "Fixture" {
		t.Fatalf("groups = %+v, error = %v", groups, err)
	}
	if name, err := directory.JoinUsername(ctx); err != nil || name != "fixture" {
		t.Fatalf("join username = %s, error = %v", name, err)
	}
	// The unavailable secure server never reached a handshake. An explicitly
	// configured ordinary LDAP backup can answer using its own protocol.
	src.URL = strings.Replace(primary, "ldap:", "ldaps:", 1)
	steps = Diagnose(ctx, src, "fixture", "fixture")
	if len(steps) != 4 || !steps[3].OK || !strings.Contains(steps[0].Detail, standby+" (plain)") {
		t.Fatalf("offline primary did not use configured fallback: %+v", steps)
	}
	untrusted := httptest.NewTLSServer(nil)
	defer untrusted.Close()
	src.URL = "ldaps://" + untrusted.Listener.Addr().String()
	src.AllowInsecureBind = false
	steps = Diagnose(ctx, src, "", "")
	if len(steps) != 1 || steps[0].OK || !strings.Contains(steps[0].Detail, "certificate signed by unknown authority") {
		t.Fatalf("TLS error activated a plain standby: %+v", steps)
	}
	directory = NewLDAP(src)
	directory.EnableBreaker()
	for i := 0; i < breakerThreshold+2; i++ {
		if _, result := directory.Check(ctx, "fixture", "fixture"); result != Unreachable {
			t.Fatalf("attempt %d downgraded after TLS failure", i)
		}
	}
	src.Servers = nil
	steps = Diagnose(ctx, src, "", "")
	if len(steps) != 1 || steps[0].OK || !strings.Contains(steps[0].Detail, "certificate") {
		t.Fatalf("untrusted TLS connection accepted: %+v", steps)
	}
	// A certificate name mismatch can skip a plain candidate and still reach
	// a trusted TLS standby; diagnostics name the winner and the earlier fault.
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: untrusted.TLS.Certificates, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go serveDirectoryFixture(c)
		}
	}()
	_, port, _ := net.SplitHostPort(untrusted.Listener.Addr().String())
	src.URL = "ldaps://localhost:" + port
	src.CACert = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: untrusted.Certificate().Raw}))
	secureBackup := "ldaps://" + tlsLn.Addr().String()
	src.Servers = []model.IdentityServer{{Name: "plain", URL: standby}, {Name: "tls", URL: secureBackup}}
	steps = Diagnose(ctx, src, "fixture", "fixture")
	if len(steps) != 4 || !steps[3].OK || !strings.Contains(steps[0].Detail, secureBackup+" (LDAPS)") ||
		!strings.Contains(steps[0].Detail, "certificate") || !strings.Contains(steps[0].Detail, "skipped plain LDAP") {
		t.Fatalf("secure fallback or diagnosis lost: %+v", steps)
	}
}

func TestDiagnoseVerifiedServiceBind(t *testing.T) {
	certServer := httptest.NewTLSServer(nil)
	defer certServer.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: certServer.TLS.Certificates, MinVersion: tls.VersionTLS12})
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
		c.SetDeadline(time.Now().Add(5 * time.Second))
		request, err := ber.ReadPacket(c)
		if err != nil {
			done <- err
			return
		}
		if len(request.Children) != 2 || request.Children[1].Tag != ldap.ApplicationBindRequest {
			done <- fmt.Errorf("expected a service bind")
			return
		}
		reply := ber.NewSequence("")
		reply.AppendChild(request.Children[0])
		bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, "")
		bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, 0, ""))
		bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		reply.AppendChild(bind)
		_, err = c.Write(reply.Bytes())
		done <- err
	}()
	src := model.IdentitySource{
		Type: "ldap", URL: "ldaps://" + ln.Addr().String(), BindDN: "CN=service", BindPassword: "fixture",
		CACert: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certServer.Certificate().Raw})),
	}
	steps := Diagnose(context.Background(), src, "", "")
	if len(steps) != 3 || !steps[0].OK || !steps[1].OK || steps[2].Detail != "base DN is empty" {
		t.Fatalf("unexpected diagnosis: %+v", steps)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
