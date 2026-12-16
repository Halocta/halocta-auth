package tacacs

import (
	"bytes"
	"net"
	"testing"
)

// exchange runs one request and its reply over a pipe between a device
// conn and a server conn, and returns what the server read.
func exchange(t *testing.T, device, server *Conn, h Header, body, reply []byte) (Header, []byte, Header, []byte) {
	t.Helper()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	device.RW, server.RW = a, b
	type read struct {
		h    Header
		body []byte
		err  error
	}
	deviceRead := make(chan read, 1)
	go func() {
		rh, rbody, err := device.ReadPacket()
		deviceRead <- read{rh, rbody, err}
	}()
	sent := make(chan error, 1)
	go func() { sent <- device.WritePacket(h, body) }()
	sh, sbody, err := server.ReadPacket()
	if err != nil {
		t.Fatalf("server read: %v", err)
	}
	if err := <-sent; err != nil {
		t.Fatalf("device write: %v", err)
	}
	rh := Header{Major: VersionMajor, Type: h.Type, SeqNo: h.SeqNo + 1, SessionID: h.SessionID}
	if err := server.WritePacket(rh, reply); err != nil {
		t.Fatalf("server write: %v", err)
	}
	got := <-deviceRead
	if got.err != nil {
		t.Fatalf("device read: %v", got.err)
	}
	return sh, sbody, got.h, got.body
}

// TestTwoKeys: while a device's key is being changed — the platform has
// the new one, the device may still have the old one — a packet is opened
// with whichever of the two it was sent with, the reply goes back with the
// same, and the server is told which it was.
func TestTwoKeys(t *testing.T) {
	start := (&AuthenStart{Action: AuthenLogin, PrivLvl: PrivUser, Type: AuthenTypeASCII,
		Service: AuthenServiceLogin, Port: "vty0"}).Encode()
	reply := (&AuthenReply{Status: AuthenStatusGetUser, ServerMsg: "Username: "}).Encode()
	cases := []struct {
		name     string
		with     string
		previous bool
	}{
		{"sent with the new key", "new-key-2026", false},
		{"sent with the old key, the device not switched yet", "old-key-2025", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := &Conn{Key: []byte("new-key-2026"), PreviousKey: []byte("old-key-2025")}
			device := &Conn{Key: []byte(tc.with)}
			h := Header{Major: VersionMajor, Type: TypeAuthen, SeqNo: 1, SessionID: 0xC0FFEE}
			sh, sbody, rh, rbody := exchange(t, device, server, h, start, reply)
			if !bytes.Equal(sbody, start) {
				t.Errorf("the server read % x, want the start packet % x", sbody, start)
			}
			if server.OpenedWithPrevious != tc.previous {
				t.Errorf("opened with the previous key = %v, want %v", server.OpenedWithPrevious, tc.previous)
			}
			if sh.SessionID != h.SessionID || rh.SeqNo != 2 {
				t.Errorf("headers = %+v / %+v", sh, rh)
			}
			want, _ := DecodeAuthenReply(reply)
			if got, err := DecodeAuthenReply(rbody); err != nil || got.Status != want.Status || got.ServerMsg != want.ServerMsg {
				t.Errorf("the device got back % x (%v), want the reply as sent % x", rbody, err, reply)
			}
		})
	}
}

// TestTwoKeysAcrossAPacketType: a packet of each kind is told apart by
// its own layout, and a packet sent with neither key is handed over as
// unread rather than taken for one of them.
func TestPlausible(t *testing.T) {
	author := (&AuthorRequest{Method: AuthenMethodTacacs, PrivLvl: PrivUser, Type: AuthenTypeASCII,
		Service: AuthenServiceLogin, User: "alice", Port: "vty0", RemAddr: "192.0.2.1",
		Args: []string{"service=shell", "cmd=show"}}).Encode()
	acct := (&AcctRequest{Flags: AcctFlagStart, Method: AuthenMethodTacacs, PrivLvl: PrivUser,
		Type: AuthenTypeASCII, Service: AuthenServiceLogin, User: "alice", Port: "vty0",
		RemAddr: "192.0.2.1", Args: []string{"task_id=1"}}).Encode()
	cont := (&AuthenContinue{UserMsg: "alice"}).Encode()
	start := (&AuthenStart{Action: AuthenLogin, PrivLvl: PrivUser, Type: AuthenTypePAP,
		Service: AuthenServiceLogin, User: "alice", Data: []byte("pw")}).Encode()
	cases := []struct {
		name string
		h    Header
		body []byte
	}{
		{"authentication start", Header{Major: VersionMajor, Type: TypeAuthen, SeqNo: 1}, start},
		{"authentication continue", Header{Major: VersionMajor, Type: TypeAuthen, SeqNo: 3}, cont},
		{"authorization request", Header{Major: VersionMajor, Type: TypeAuthor, SeqNo: 1}, author},
		{"accounting request", Header{Major: VersionMajor, Type: TypeAcct, SeqNo: 1}, acct},
	}
	right, wrong := []byte("the-device-key"), []byte("not-the-device-key")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !Plausible(tc.h, tc.body) {
				t.Fatal("a well-formed request is not plausible")
			}
			opened := Obfuscate(tc.body, tc.h.SessionID, right, tc.h.Version(), tc.h.SeqNo)
			applyPad(opened, tc.h.SessionID, wrong, tc.h.Version(), tc.h.SeqNo)
			if Plausible(tc.h, opened) {
				t.Fatal("the request opened with the wrong key passed for a well-formed one")
			}
			server := &Conn{Key: right, PreviousKey: wrong}
			device := &Conn{Key: []byte("a-third-key")}
			_, got, _, _ := exchange(t, device, server, tc.h, tc.body, (&AuthenReply{Status: AuthenStatusFail}).Encode())
			if Plausible(tc.h, got) {
				t.Errorf("a packet under neither key was taken for one of them: % x", got)
			}
		})
	}
}
