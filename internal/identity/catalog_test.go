package identity

import (
	"context"
	"errors"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"halocta/internal/model"
)

func TestCatalogLookupSettings(t *testing.T) {
	src := model.IdentitySource{Type: "ad", URL: "ldaps://sh1.example:3269", Servers: []model.IdentityServer{
		{Name: "sh1", URL: "ldaps://sh1.example:3269", Site: "sh"},
		{Name: "sh2", URL: "ldaps://sh2.example:3269", Site: "sh"},
		{Name: "shared", URL: "ldap://shared.example:3268"},
	}}
	l := NewSnapshotLDAP(src, true)
	if l.Health()[1].Server != "sh2" {
		t.Fatal("second site-local server lost its priority")
	}
	tlsConfig, err := l.tlsConfig("ldap://sh2.example:3268")
	if err != nil || tlsConfig.ServerName != "sh2.example" || tlsConfig.InsecureSkipVerify {
		t.Fatal("StartTLS must verify the selected directory server")
	}
	controls := l.searchControls()
	if len(controls) != 1 || controls[0].GetControlType() != ldap.ControlTypeMicrosoftSearchOptions {
		t.Fatal("missing forest search control")
	}
	if l.loginFilter("a@child.example") != "(&(objectClass=user)(userPrincipalName=a@child.example))" || l.loginFilter("a") != "(&(objectClass=user)(sAMAccountName=a))" {
		t.Fatal("unexpected AD login filter")
	}
	src.BaseDN = "DC=example"
	if NewLDAP(src).forestSearch() {
		t.Fatal("tree scope expanded to whole forest")
	}
	src.BaseDN = ""
	src.Servers[1].URL = "ldap://sh2.example:389"
	if NewLDAP(src).forestSearch() {
		t.Fatal("mixed endpoint scope accepted as forest")
	}
}

func TestLDAPRejectsAmbiguousAccount(t *testing.T) {
	for _, result := range []uint16{ldap.LDAPResultSuccess, ldap.LDAPResultSizeLimitExceeded} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			request, err := ber.ReadPacket(conn)
			if err != nil {
				done <- err
				return
			}
			send := func(op *ber.Packet) error {
				m := ber.NewSequence("")
				m.AppendChild(request.Children[0])
				m.AppendChild(op)
				_, err := conn.Write(m.Bytes())
				return err
			}
			for _, dn := range []string{"CN=Alex,DC=east", "CN=Alex,DC=west"} {
				entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
				entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, ""))
				entry.AppendChild(ber.NewSequence(""))
				if err := send(entry); err != nil {
					done <- err
					return
				}
			}
			end := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "")
			end.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(result), ""))
			for i := 0; i < 2; i++ {
				end.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
			}
			done <- send(end)
		}()
		provider := NewLDAP(model.IdentitySource{Type: "ad", URL: "ldap://" + ln.Addr().String(), BaseDN: "DC=example"})
		_, _, ok, lookupErr := provider.Lookup(context.Background(), "alex")
		ln.Close()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if ok || !errors.Is(lookupErr, ErrDirectoryAccount) {
			t.Fatalf("ambiguous search code %d: ok %v, err %v", result, ok, lookupErr)
		}
	}
}
