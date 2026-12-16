package server

import (
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/tacacs"
)

// Drive a TACACS+ login through an LDAP search and an actual simple-bind request.
// The directory fixture accepts exactly the original password for the enrolled SID.
func TestCombinedADLogin(t *testing.T) {
	const password = "directory-pass123456"
	fixture := httptest.NewTLSServer(nil)
	fixture.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := tls.NewListener(tcp, fixture.TLS)
	defer listener.Close()
	binds := make(chan string, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				req, err := ber.ReadPacket(conn)
				if err != nil {
					return
				}
				send := func(op *ber.Packet) {
					msg := ber.NewSequence("")
					msg.AppendChild(req.Children[0])
					msg.AppendChild(op)
					conn.Write(msg.Bytes())
				}
				request := req.Children[1]
				tag := ldap.ApplicationSearchResultDone
				rc := 0
				switch request.Tag {
				case ldap.ApplicationSearchRequest:
					entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
					entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "CN=ray,DC=lab", ""))
					attrs := ber.NewSequence("")
					for k, v := range map[string]string{"sAMAccountName": "ray", "userAccountControl": "512", "memberOf": "CN=staff,DC=lab", "objectSid": "\x01\x01\x00\x00\x00\x00\x00\x05\x2a\x00\x00\x00"} {
						attr := ber.NewSequence("")
						attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, ""))
						values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
						values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, ""))
						attr.AppendChild(values)
						attrs.AppendChild(attr)
					}
					entry.AppendChild(attrs)
					send(entry)
				case ldap.ApplicationBindRequest:
					tag = ldap.ApplicationBindResponse
					got := string(request.Children[2].Data.Bytes())
					binds <- got
					if got != password {
						rc = ldap.LDAPResultInvalidCredentials
					}
				default:
					return
				}
				result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(tag), nil, "")
				result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, rc, ""))
				for range 2 {
					result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
				}
				send(result)
			}()
		}
	}()
	cfg := testConfig(t)
	cfg.IdentitySources = []model.IdentitySource{{Name: "directory", Type: "ad", CACert: string(ca), URL: "ldaps://" + listener.Addr().String(), BaseDN: "DC=lab"}}
	cfg.ManagedFactors = []model.ManagedFactor{{Source: "directory", Principal: "S-1-5-42", Secret: mfaSecret}}
	client := dialAt(t, startServerWithConfig(t, nil, cfg))
	code, err := otp.Code(mfaSecret, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	req := tacacs.AuthenStart{Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin, User: "ray", Data: []byte(password + code)}
	if reply := client.authen(701, req.Encode()); reply.Status != tacacs.AuthenStatusPass {
		t.Fatalf("combined AD login returned %v", reply.Status)
	}
	if len(binds) != 1 || <-binds != password {
		t.Fatal("expected one AD bind with only the password")
	}
}
