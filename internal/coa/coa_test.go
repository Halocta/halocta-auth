package coa

import (
	"crypto/md5"
	"net"
	"strconv"
	"strings"
	"testing"
)

// fakeNAS answers Disconnect-Requests like a real device would.
type fakeNAS struct {
	conn  *net.UDPConn
	reply byte // ACK (41) or NAK (42)
}

func newFakeNAS(t *testing.T, reply byte) *fakeNAS {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	nas := &fakeNAS{conn: conn, reply: reply}
	go nas.serve()
	return nas
}

func (n *fakeNAS) port() int { return n.conn.LocalAddr().(*net.UDPAddr).Port }

// serve validates the incoming packet and answers with a properly
// authenticator-signed reply, mirroring RFC 5176 §3.
func (n *fakeNAS) serve() {
	buf := make([]byte, 512)
	for {
		nr, from, err := n.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		req := buf[:nr]
		if req[0] != disconnectRequest {
			continue
		}
		secret := []byte("testsecret")
		resp := []byte{n.reply, req[1], 0, 20}
		resp = append(resp, make([]byte, 16)...)
		h := md5.New()
		h.Write(resp[:4])
		h.Write(req[4:20]) // request authenticator
		h.Write(resp[20:])
		h.Write(secret)
		copy(resp[4:20], h.Sum(nil))
		_, _ = n.conn.WriteToUDP(resp, from)
	}
}

func TestDisconnectACK(t *testing.T) {
	nas := newFakeNAS(t, disconnectACK)
	// Explicit host:port form (tests use a random port).
	addr := "127.0.0.1:" + strconv.Itoa(nas.port())
	if err := Disconnect(addr, "testsecret", "alice", "sess-1"); err != nil {
		t.Fatalf("ack case: %v", err)
	}
}

func TestDisconnectNAK(t *testing.T) {
	nas := newFakeNAS(t, disconnectNAK)
	addr := "127.0.0.1:" + strconv.Itoa(nas.port())
	err := Disconnect(addr, "testsecret", "alice", "sess-1")
	if err == nil || !strings.Contains(err.Error(), "NAK") {
		t.Fatalf("nak case: %v", err)
	}
}

func TestDisconnectBadSecret(t *testing.T) {
	nas := newFakeNAS(t, disconnectACK)
	addr := "127.0.0.1:" + strconv.Itoa(nas.port())
	err := Disconnect(addr, "wrongsecret", "alice", "sess-1")
	if err == nil || !strings.Contains(err.Error(), "authenticator") {
		t.Fatalf("bad secret case: %v", err)
	}
}

func TestDisconnectValidation(t *testing.T) {
	if err := Disconnect("", "s", "u", "1"); err == nil || !strings.Contains(err.Error(), "no NAS") {
		t.Fatalf("empty NAS: %v", err)
	}
	if err := Disconnect("127.0.0.1", "", "u", "1"); err == nil || !strings.Contains(err.Error(), "no RADIUS secret") {
		t.Fatalf("empty secret: %v", err)
	}
}
