package tacacs

import (
	"bytes"
	"reflect"
	"testing"
)

func TestAcctRequestRoundTrip(t *testing.T) {
	req := &AcctRequest{
		Flags:   AcctFlagStart,
		Method:  AuthenMethodTacacs,
		PrivLvl: PrivUser,
		Type:    AuthenTypeASCII,
		Service: AuthenServiceLogin,
		User:    "alice",
		Port:    "tty0",
		Args:    []string{"task_id=1", "start_time=1730000000", "service=shell", "cmd=show version"},
	}
	// Acct uses the same service enumeration as authentication.
	req.Service = AuthenServiceLogin
	got, err := DecodeAcctRequest(req.Encode())
	if err != nil {
		t.Fatalf("DecodeAcctRequest: %v", err)
	}
	if !reflect.DeepEqual(got, req) {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, req)
	}
}

func TestAcctRequestWireLayout(t *testing.T) {
	// flags, method, priv, type, service, user_len, port_len, rem_len,
	// arg_cnt, then fields.
	req := &AcctRequest{
		Flags: AcctFlagStop, Method: AuthenMethodTacacs, PrivLvl: 1,
		Type: AuthenTypeASCII, Service: AuthenServiceLogin,
		User: "al", Args: []string{"x=1"},
	}
	want := []byte{
		byte(AcctFlagStop), byte(AuthenMethodTacacs), 1,
		byte(AuthenTypeASCII), byte(AuthenServiceLogin),
		2, 0, 0, 1, // user_len, port_len, rem_len, arg_cnt
		4, // arg_len: "x=1" (3) + NUL — table precedes the fields
		'a', 'l',
		'x', '=', '1', 0,
	}
	if got := req.Encode(); !bytes.Equal(got, want) {
		t.Fatalf("wire bytes\n got  % x\n want % x", got, want)
	}
}

func TestAcctReplyRoundTrip(t *testing.T) {
	reply := &AcctReply{Status: AcctStatusSuccess, ServerMsg: "recorded"}
	got, err := DecodeAcctReply(reply.Encode())
	if err != nil {
		t.Fatalf("DecodeAcctReply: %v", err)
	}
	if !reflect.DeepEqual(got, reply) {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, reply)
	}
}

func TestAcctReplyFieldOrder(t *testing.T) {
	// server_msg_len and data_len precede status, unlike other replies.
	b := (&AcctReply{Status: AcctStatusError, ServerMsg: "db down"}).Encode()
	want := []byte{0, 7, 0, 0, byte(AcctStatusError), 'd', 'b', ' ', 'd', 'o', 'w', 'n'}
	if !bytes.Equal(b, want) {
		t.Fatalf("wire bytes\n got  % x\n want % x", b, want)
	}
}
