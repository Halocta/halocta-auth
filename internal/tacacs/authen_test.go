package tacacs

import (
	"bytes"
	"reflect"
	"testing"
)

func TestAuthenStartRoundTrip(t *testing.T) {
	start := &AuthenStart{
		Action:  AuthenLogin,
		PrivLvl: PrivUser,
		Type:    AuthenTypePAP,
		Service: AuthenServiceLogin,
		User:    "alice",
		Port:    "tty0",
		RemAddr: "10.0.0.1",
		Data:    []byte("secret-pap-password"),
	}
	got, err := DecodeAuthenStart(start.Encode())
	if err != nil {
		t.Fatalf("DecodeAuthenStart: %v", err)
	}
	if !reflect.DeepEqual(got, start) {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, start)
	}
}

func TestAuthenStartPAPWireLayout(t *testing.T) {
	// Fixed part: action, priv, type, service, four field lengths.
	start := &AuthenStart{Action: AuthenLogin, PrivLvl: 1, Type: AuthenTypePAP,
		Service: AuthenServiceLogin, User: "al", Data: []byte("pw")}
	want := []byte{1, 1, 2, 1, 2, 0, 0, 2, 'a', 'l', 'p', 'w'}
	if got := start.Encode(); !bytes.Equal(got, want) {
		t.Fatalf("wire bytes % x, want % x", got, want)
	}
}

func TestAuthenStartTruncated(t *testing.T) {
	valid := (&AuthenStart{User: "alice", Data: []byte("x")}).Encode()
	if _, err := DecodeAuthenStart(valid[:len(valid)-1]); err == nil {
		t.Fatal("truncated body accepted")
	}
}

func TestAuthenContinueRoundTrip(t *testing.T) {
	for _, abort := range []bool{false, true} {
		cont := &AuthenContinue{UserMsg: "the answer", Data: []byte{1, 2}, Abort: abort}
		got, err := DecodeAuthenContinue(cont.Encode())
		if err != nil {
			t.Fatalf("DecodeAuthenContinue: %v", err)
		}
		if !reflect.DeepEqual(got, cont) {
			t.Fatalf("round trip mismatch (abort=%v):\n got  %+v\n want %+v", abort, got, cont)
		}
	}
}

func TestAuthenReplyRoundTrip(t *testing.T) {
	reply := &AuthenReply{
		Status:    AuthenStatusGetPass,
		Flags:     AuthenReplyFlagNOECHO,
		ServerMsg: "Password: ",
		Data:      []byte("x"),
	}
	got, err := DecodeAuthenReply(reply.Encode())
	if err != nil {
		t.Fatalf("DecodeAuthenReply: %v", err)
	}
	if !reflect.DeepEqual(got, reply) {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, reply)
	}
}
