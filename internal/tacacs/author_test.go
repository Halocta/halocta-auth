package tacacs

import (
	"bytes"
	"reflect"
	"testing"
)

func TestAuthorRequestRoundTrip(t *testing.T) {
	req := &AuthorRequest{
		Method:  AuthenMethodTacacs,
		PrivLvl: PrivUser,
		Type:    AuthenTypeASCII,
		Service: AuthenServiceLogin,
		User:    "alice",
		Port:    "tty0",
		RemAddr: "10.0.0.1",
		Args:    []string{"service=shell", "cmd=show", "cmdarg-1=version"},
	}
	got, err := DecodeAuthorRequest(req.Encode())
	if err != nil {
		t.Fatalf("DecodeAuthorRequest: %v", err)
	}
	if !reflect.DeepEqual(got, req) {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, req)
	}
}

// TestAuthorRequestArgLengthsIncludesNUL pins the wire convention: argument
// length bytes count the NUL terminator, matching tac_plus and the devices
// validated against it.
func TestAuthorRequestArgLengthsIncludesNUL(t *testing.T) {
	req := &AuthorRequest{
		Method: AuthenMethodTacacs, PrivLvl: PrivUser,
		Type: AuthenTypeASCII, Service: AuthenServiceLogin,
		User: "a", Args: []string{"service=shell"},
	}
	b := req.Encode()
	// 8 fixed bytes, then the arg_len table at index 8 (RFC 8907 section
	// 4.2: the table precedes user/port/rem_addr/args).
	if got, want := b[8], byte(len("service=shell")+1); got != want {
		t.Fatalf("arg_len = %d, want %d (string + NUL)", got, want)
	}
	if !bytes.HasSuffix(b, []byte("service=shell\x00")) {
		t.Fatalf("argument not NUL-terminated: % x", b)
	}
}

// TestDecodeAuthorRequestToleratesMissingNUL covers implementations that
// write the length without the NUL terminator.
func TestDecodeAuthorRequestToleratesMissingNUL(t *testing.T) {
	arg := "service=shell"
	b := []byte{
		byte(AuthenMethodTacacs), byte(PrivUser), byte(AuthenTypeASCII), byte(AuthenServiceLogin),
		1, 0, 0, 1, // user_len, port_len, rem_len, arg_cnt
		byte(len(arg)), // arg_len table precedes the fields
		'a',
	}
	b = append(b, arg...)
	got, err := DecodeAuthorRequest(b)
	if err != nil {
		t.Fatalf("DecodeAuthorRequest: %v", err)
	}
	if len(got.Args) != 1 || got.Args[0] != arg {
		t.Fatalf("args = %v, want [%s]", got.Args, arg)
	}
}

func TestAuthorResponseRoundTrip(t *testing.T) {
	resp := &AuthorResponse{
		Status:    AuthorStatusPassAdd,
		ServerMsg: "ok",
		Data:      []byte{9},
		Args:      []string{"priv-lvl=15", "idletime=10"},
	}
	got, err := DecodeAuthorResponse(resp.Encode())
	if err != nil {
		t.Fatalf("DecodeAuthorResponse: %v", err)
	}
	if !reflect.DeepEqual(got, resp) {
		t.Fatalf("round trip mismatch:\n got  %+v\n want %+v", got, resp)
	}
}

func TestAuthorResponseArgCountOverflow(t *testing.T) {
	b := (&AuthorResponse{Status: AuthorStatusPassAdd, Args: []string{"a=b"}}).Encode()
	b[1] = 200 // lie about arg_cnt
	if _, err := DecodeAuthorResponse(b); err == nil {
		t.Fatal("bogus arg_cnt accepted")
	}
}

// TestDecodeAuthorRequestCiscoCapture preserves the IOS argument layout
// in a synthetic exec authorization request. All identifying fields are
// examples. The arguments are "service=shell" and "cmd*".
func TestDecodeAuthorRequestCiscoCapture(t *testing.T) {
	body := mustHex(t,
		"0601010106040c02"+ // method, priv, type, service, lens, arg_cnt=2
			"0d04"+ // arg_len table: 13, 4
			"64656d6f3031"+ // user "demo01"
			"74747934"+ // port "tty4"
			"3139382e35312e3130302e37"+ // rem "198.51.100.7"
			"736572766963653d7368656c6c"+ // 13 bytes: "service=shell" (no NUL)
			"636d642a") // 4 bytes: "cmd*"
	r, err := DecodeAuthorRequest(body)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if r.User != "demo01" || r.Port != "tty4" || r.RemAddr != "198.51.100.7" {
		t.Fatalf("fields: %+v", r)
	}
	if len(r.Args) != 2 || r.Args[0] != "service=shell" || r.Args[1] != "cmd*" {
		t.Fatalf("args: %v", r.Args)
	}
}
