// radius-client is a minimal RADIUS client for driving Halocta Auth without a
// NAS at hand. It supports PAP and MS-CHAPv2 (including the
// Message-Authenticator HMAC required by modern servers) and prints the
// reply code and attributes:
//
//	go run ./examples/radius-client -host 127.0.0.1:1812 -secret demokey \
//	    -user alice -pass secret -method mschapv2
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"time"

	"halocta/internal/mschap"
)

const (
	attrUserName             = 1
	attrUserPassword         = 2
	attrNASIPAddress         = 4
	attrVendorSpecific       = 26
	attrMessageAuthenticator = 80

	vendorMicrosoft    = 311
	vsaMSCHAPChallenge = 11
	vsaMSCHAP2Response = 25
	vsaMSCHAP2Success  = 26
)

func main() {
	host := flag.String("host", "127.0.0.1:1812", "server address")
	secret := flag.String("secret", "", "shared secret")
	user := flag.String("user", "", "username")
	pass := flag.String("pass", "", "password")
	method := flag.String("method", "pap", "pap | mschapv2")
	flag.Parse()
	if *user == "" || *pass == "" || *secret == "" {
		log.Fatal("-user, -pass and -secret are required")
	}

	conn, err := net.DialTimeout("udp", *host, 3*time.Second)
	if err != nil {
		log.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	reqAuth := makeAuthenticator()
	var attrs []byte
	attrs = append(attrs, attribute(attrUserName, []byte(*user))...)
	switch *method {
	case "pap":
		attrs = append(attrs, attribute(attrUserPassword, obfuscatePassword(*pass, reqAuth, *secret))...)
	case "mschapv2":
		attrs = append(attrs, buildMSCHAPv2(*user, *pass)...)
	default:
		log.Fatalf("unknown method %q", *method)
	}
	attrs = append(attrs, attribute(attrNASIPAddress, []byte{127, 0, 0, 1})...)

	code, replyAttrs, err := roundTrip(conn, []byte(*secret), reqAuth, attrs)
	if err != nil {
		log.Fatalf("round trip: %v", err)
	}
	fmt.Printf("REPLY  : %s\n", codeName(code))
	for _, a := range replyAttrs {
		fmt.Printf("ATTR   : %s\n", a)
	}
	if code != 2 { // Access-Accept
		os.Exit(1)
	}
}

// roundTrip assembles one Access-Request with a zeroed Message-Authenticator,
// computes its HMAC, sends, and returns the parsed reply.
func roundTrip(conn net.Conn, secret, reqAuth, attrs []byte) (byte, []string, error) {
	id := byte(time.Now().UnixNano() & 0xff)

	// The zeroed Message-Authenticator must be inside the packet (and its
	// length) before the HMAC is computed and written back.
	pkt := buildPacket(1, id, reqAuth, append(attrs, attribute(attrMessageAuthenticator, make([]byte, 16))...))
	mac := hmac.New(md5.New, secret)
	mac.Write(pkt)
	copy(pkt[len(pkt)-16:], mac.Sum(nil))

	if _, err := conn.Write(pkt); err != nil {
		return 0, nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return 0, nil, err
	}
	reply := buf[:n]
	if n < 20 || reply[0] != 2 && reply[0] != 3 {
		return 0, nil, fmt.Errorf("unexpected reply code %d", reply[0])
	}
	// Response authenticator: MD5 over the packet with the request
	// authenticator in place.
	want := md5.Sum(append(append(append([]byte{reply[0], reply[1], reply[2], reply[3]},
		reqAuth...), reply[20:]...), secret...))
	if !bytes.Equal(want[:], reply[4:20]) {
		return 0, nil, fmt.Errorf("response authenticator mismatch")
	}
	return reply[0], parseAttributes(reply[20:]), nil
}

func buildPacket(code, id byte, auth, attrs []byte) []byte {
	pkt := make([]byte, 20, 20+len(attrs))
	pkt[0], pkt[1] = code, id
	binary.BigEndian.PutUint16(pkt[2:4], uint16(20+len(attrs)))
	copy(pkt[4:20], auth)
	return append(pkt, attrs...)
}

func attribute(typ byte, value []byte) []byte {
	a := make([]byte, 2+len(value))
	a[0], a[1] = typ, byte(2+len(value))
	copy(a[2:], value)
	return a
}

func vsa(vtype byte, value []byte) []byte {
	v := make([]byte, 6+len(value))
	binary.BigEndian.PutUint32(v[0:4], vendorMicrosoft)
	// The VSA sub-length counts vtype + vlen + value, not the vendor id.
	v[4], v[5] = vtype, byte(2+len(value))
	copy(v[6:], value)
	return attribute(attrVendorSpecific, v)
}

func makeAuthenticator() []byte {
	a := make([]byte, 16)
	_, _ = rand.Read(a)
	return a
}

// obfuscatePassword implements RFC 2865 section 5.2 password hiding.
func obfuscatePassword(password string, reqAuth []byte, secret string) []byte {
	pwd := []byte(password)
	if n := len(pwd) % 16; n != 0 {
		pwd = append(pwd, bytes.Repeat([]byte{0}, 16-n)...)
	}
	var out []byte
	prev := reqAuth
	for i := 0; i < len(pwd); i += 16 {
		h := md5.Sum(append([]byte(secret), prev...))
		block := make([]byte, 16)
		for j := 0; j < 16; j++ {
			block[j] = pwd[i+j] ^ h[j]
		}
		out = append(out, block...)
		prev = block
	}
	return out
}

// buildMSCHAPv2 produces MS-CHAP-Challenge and MS-CHAP2-Response attributes
// exactly as a NAS would.
func buildMSCHAPv2(username, password string) []byte {
	authChallenge := make([]byte, 16)
	_, _ = rand.Read(authChallenge)
	peerChallenge := make([]byte, 16)
	_, _ = rand.Read(peerChallenge)
	ntHash := mschap.NtPasswordHash(password)
	ntResp := mschap.NtChallengeResponse(
		mschap.ChallengeHash(peerChallenge, authChallenge, username), ntHash)

	resp := make([]byte, 50)
	resp[0] = 1 // ident
	copy(resp[2:18], peerChallenge)
	copy(resp[26:50], ntResp)

	var attrs []byte
	attrs = append(attrs, vsa(vsaMSCHAPChallenge, authChallenge)...)
	attrs = append(attrs, vsa(vsaMSCHAP2Response, resp)...)
	return attrs
}

func parseAttributes(attrs []byte) []string {
	var out []string
	for len(attrs) >= 2 {
		typ, l := attrs[0], int(attrs[1])
		if l < 2 || l > len(attrs) {
			break
		}
		val := attrs[2:l]
		name := ""
		if n, ok := attrNames[typ]; ok {
			name = n
		}
		switch {
		case name != "":
			out = append(out, fmt.Sprintf("%s = %q", name, val))
		case typ == attrUserName:
			out = append(out, fmt.Sprintf("User-Name = %q", val))
		case typ == attrMessageAuthenticator:
			out = append(out, fmt.Sprintf("Message-Authenticator = 0x%s", hex.EncodeToString(val)))
		case typ == attrVendorSpecific && len(val) >= 6:
			vendor := binary.BigEndian.Uint32(val[0:4])
			vtype, vlen := val[4], int(val[5])
			if vlen < 2 || 6+vlen-2 > len(val) {
				break
			}
			vdata := val[6 : 4+vlen]
			name := fmt.Sprintf("VSA(%d,%d)", vendor, vtype)
			switch {
			case vendor == vendorMicrosoft && vtype == vsaMSCHAP2Success:
				name = "MS-CHAP2-Success"
			case vendor == vendorMicrosoft && vtype == vsaMSCHAPChallenge:
				name = "MS-CHAP-Challenge"
			}
			if vendor == vendorMicrosoft && (vtype == vsaMSCHAP2Success || vtype == vsaMSCHAPChallenge) {
				out = append(out, fmt.Sprintf("%s = %q", name, printable(vdata)))
			} else {
				out = append(out, fmt.Sprintf("%s = 0x%s", name, hex.EncodeToString(vdata)))
			}
		default:
			out = append(out, fmt.Sprintf("Attr(%d) = 0x%s", typ, hex.EncodeToString(val)))
		}
		attrs = attrs[l:]
	}
	return out
}

// printable renders ident-prefixed binary values as ident + ASCII.
func printable(v []byte) string {
	if len(v) > 0 && v[0] < 0x20 {
		return fmt.Sprintf("0x%02x %s", v[0], string(v[1:]))
	}
	return string(v)
}

var attrNames = map[byte]string{
	11: "Filter-Id",
	18: "Reply-Message",
	27: "Session-Timeout",
	64: "Tunnel-Type",
	65: "Tunnel-Medium-Type",
	81: "Tunnel-Private-Group-ID",
}

func codeName(c byte) string {
	switch c {
	case 2:
		return "Access-Accept"
	case 3:
		return "Access-Reject"
	default:
		return fmt.Sprintf("Code(%d)", c)
	}
}
