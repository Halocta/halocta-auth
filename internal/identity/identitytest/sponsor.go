// Package identitytest supplies a loopback LDAPS directory for integration tests.
package identitytest

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"halocta/internal/model"
)

const SponsorSID = "S-1-5-21-100-200-300-1001"
const SponsorPassword = "directory-pass"

// SponsorAD maps ray (UPN ray@lab.example) to staff. It serves both the UPN
// lookup and the SAM + UPN search on the same connection before a user bind.
func SponsorAD(t testing.TB) model.IdentitySource {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	fixture.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})
	listener, err := tls.Listen("tcp", "127.0.0.1:0", fixture.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveSponsor(conn)
		}
	}()
	return model.IdentitySource{Name: "corp", Type: "ad", CACert: string(ca),
		URL: "ldaps://" + listener.Addr().String(), BaseDN: "DC=lab",
		GroupMap: map[string][]string{"CN=staff,DC=lab": {"staff"}}}
}

func octet(text string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, text, "")
}

func sponsorEntry() *ber.Packet {
	sid := []byte{1, 5, 0, 0, 0, 0, 0, 5}
	for _, n := range []uint32{21, 100, 200, 300, 1001} {
		sid = binary.LittleEndian.AppendUint32(sid, n)
	}
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	entry.AppendChild(octet("CN=ray,DC=lab"))
	attrs := ber.NewSequence("")
	for k, v := range map[string]string{"sAMAccountName": "ray", "userAccountControl": "512",
		"memberOf": "CN=staff,DC=lab", "objectSid": string(sid), "userPrincipalName": "ray@lab.example"} {
		attr := ber.NewSequence("")
		attr.AppendChild(octet(k))
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		values.AppendChild(octet(v))
		attr.AppendChild(values)
		attrs.AppendChild(attr)
	}
	entry.AppendChild(attrs)
	return entry
}

func serveSponsor(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	for {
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
		tag, rc := ldap.ApplicationSearchResultDone, 0
		switch request.Tag {
		case ldap.ApplicationSearchRequest:
			filter, err := ldap.DecompileFilter(request.Children[6])
			if err != nil {
				return
			}
			filter = strings.ToLower(filter)
			if strings.Contains(filter, "(userprincipalname=ray@lab.example)") ||
				(strings.Contains(filter, "(samaccountname=ray)") && !strings.Contains(filter, "(userprincipalname=")) {
				send(sponsorEntry())
			}
		case ldap.ApplicationBindRequest:
			tag = ldap.ApplicationBindResponse
			if request.Children[1].Data.String() != "CN=ray,DC=lab" || request.Children[2].Data.String() != SponsorPassword {
				rc = ldap.LDAPResultInvalidCredentials
			}
		default:
			return
		}
		result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(tag), nil, "")
		result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, rc, ""))
		result.AppendChild(octet(""))
		result.AppendChild(octet(""))
		send(result)
	}
}
