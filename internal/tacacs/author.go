package tacacs

import (
	"encoding/binary"
	"fmt"
)

// AuthenMethod records how the user was authenticated.
type AuthenMethod byte

const (
	AuthenMethodNotSet  AuthenMethod = 0
	AuthenMethodNone    AuthenMethod = 1
	AuthenMethodKrb5    AuthenMethod = 2
	AuthenMethodLine    AuthenMethod = 3
	AuthenMethodEnable  AuthenMethod = 4
	AuthenMethodLocal   AuthenMethod = 5
	AuthenMethodTacacs  AuthenMethod = 6
	AuthenMethodGuest   AuthenMethod = 8
	AuthenMethodRadius  AuthenMethod = 16
	AuthenMethodNT      AuthenMethod = 17
	AuthenMethodUnknown AuthenMethod = 255
)

// AuthorStatus is the status of an authorization RESPONSE.
type AuthorStatus byte

const (
	AuthorStatusPassAdd  AuthorStatus = 1    // accept, append args to device's set
	AuthorStatusPassRepl AuthorStatus = 2    // accept, replace device's args
	AuthorStatusFail     AuthorStatus = 0x11 // deny
	AuthorStatusError    AuthorStatus = 0x12 // server error
	AuthorStatusFollow   AuthorStatus = 0x21 // redirect
)

// AuthorRequest is the authorization REQUEST body (RFC 8907 section 5.2.1).
// Args carries ordered av-pairs such as "service=shell", "cmd=show",
// "cmdarg-1=version".
type AuthorRequest struct {
	Method  AuthenMethod
	PrivLvl PrivLevel
	Type    AuthenType
	Service AuthenService
	User    string
	Port    string
	RemAddr string
	Args    []string
}

// Encode marshals the body.
func (r *AuthorRequest) Encode() []byte {
	b := make([]byte, 8, r.encodedLen())
	b[0] = byte(r.Method)
	b[1] = byte(r.PrivLvl)
	b[2] = byte(r.Type)
	b[3] = byte(r.Service)
	b[4] = byte(len(r.User))
	b[5] = byte(len(r.Port))
	b[6] = byte(len(r.RemAddr))
	b[7] = byte(len(r.Args))
	// RFC 8907 section 4.2: arg_len table precedes the variable fields.
	b = appendArgLengths(b, r.Args)
	b = append(b, r.User...)
	b = append(b, r.Port...)
	b = append(b, r.RemAddr...)
	b = appendArgs(b, r.Args)
	return b
}

func (r *AuthorRequest) encodedLen() int {
	n := 8 + len(r.User) + len(r.Port) + len(r.RemAddr) + len(r.Args)
	for _, a := range r.Args {
		n += len(a) + 1
	}
	return n
}

// DecodeAuthorRequest parses an authorization REQUEST body.
func DecodeAuthorRequest(body []byte) (*AuthorRequest, error) {
	if len(body) < 8 {
		return nil, fmt.Errorf("tacacs: author request too short: %d bytes", len(body))
	}
	r := &AuthorRequest{
		Method:  AuthenMethod(body[0]),
		PrivLvl: PrivLevel(body[1]),
		Type:    AuthenType(body[2]),
		Service: AuthenService(body[3]),
	}
	userLen, portLen, remLen := int(body[4]), int(body[5]), int(body[6])
	argCnt := int(body[7])
	// RFC 8907 section 4.2: the argument-length table sits between the
	// fixed header and the variable fields.
	if len(body) < 8+argCnt {
		return nil, fmt.Errorf("tacacs: author request: arg_len table truncated")
	}
	argLens := make([]int, argCnt)
	for i := range argLens {
		argLens[i] = int(body[8+i])
	}
	fields, rest, err := splitFixed(body[8+argCnt:], userLen, portLen, remLen)
	if err != nil {
		return nil, fmt.Errorf("tacacs: author request: %w", err)
	}
	r.User, r.Port, r.RemAddr = fields[0], fields[1], fields[2]
	args, err := decodeArgs(rest, argLens)
	if err != nil {
		return nil, fmt.Errorf("tacacs: author request: %w", err)
	}
	r.Args = args
	return r, nil
}

// AuthorResponse is the authorization RESPONSE body.
type AuthorResponse struct {
	Status    AuthorStatus
	ServerMsg string
	Data      []byte
	Args      []string
}

// Encode marshals the body: status, arg_cnt, msg/data lengths, arg lengths,
// args, then server_msg and data.
func (r *AuthorResponse) Encode() []byte {
	total := 6 + len(r.Args) + len(r.ServerMsg) + len(r.Data)
	for _, a := range r.Args {
		total += len(a) + 1
	}
	b := make([]byte, 6, total)
	b[0] = byte(r.Status)
	b[1] = byte(len(r.Args))
	binary.BigEndian.PutUint16(b[2:4], uint16(len(r.ServerMsg)))
	binary.BigEndian.PutUint16(b[4:6], uint16(len(r.Data)))
	// RFC 8907 section 4.3: arg_len table precedes args, server_msg, data.
	b = appendArgLengths(b, r.Args)
	b = appendArgs(b, r.Args)
	b = append(b, r.ServerMsg...)
	b = append(b, r.Data...)
	return b
}

// DecodeAuthorResponse parses an authorization RESPONSE body.
func DecodeAuthorResponse(body []byte) (*AuthorResponse, error) {
	if len(body) < 6 {
		return nil, fmt.Errorf("tacacs: author response too short: %d bytes", len(body))
	}
	r := &AuthorResponse{
		Status: AuthorStatus(body[0]),
	}
	argCnt := int(body[1])
	msgLen := int(binary.BigEndian.Uint16(body[2:4]))
	dataLen := int(binary.BigEndian.Uint16(body[4:6]))
	if len(body) < 6+argCnt {
		return nil, fmt.Errorf("tacacs: author response: arg_len table truncated")
	}
	argLens := make([]int, argCnt)
	for i := range argLens {
		argLens[i] = int(body[6+i])
	}
	rest := body[6+argCnt:]
	args, err := decodeArgs(rest, argLens)
	if err != nil {
		return nil, fmt.Errorf("tacacs: author response: %w", err)
	}
	r.Args = args
	argsWire := 0
	for _, l := range argLens {
		argsWire += l
	}
	rest = rest[argsWire:]
	if got, want := len(rest), msgLen+dataLen; got != want {
		return nil, fmt.Errorf("tacacs: author response length mismatch: trailing %d bytes, msg+data need %d", got, want)
	}
	r.ServerMsg = string(rest[:msgLen])
	r.Data = append([]byte(nil), rest[msgLen:]...)
	return r, nil
}

// splitFixed cuts buf into the first n fixed-length string fields plus the
// remainder.
func splitFixed(buf []byte, lens ...int) ([]string, []byte, error) {
	out := make([]string, len(lens))
	off := 0
	for i, l := range lens {
		if off+l > len(buf) {
			return nil, nil, fmt.Errorf("length mismatch: need %d bytes at offset %d, have %d", l, off, len(buf)-off)
		}
		out[i] = string(buf[off : off+l])
		off += l
	}
	return out, buf[off:], nil
}

// appendArgLengths writes one length byte per argument. Lengths include the
// NUL terminator, which is what tac_plus and every device tested against it
// put on the wire.
func appendArgLengths(b []byte, args []string) []byte {
	for _, a := range args {
		b = append(b, byte(len(a)+1))
	}
	return b
}

// appendArgs writes the arguments, each NUL-terminated.
func appendArgs(b []byte, args []string) []byte {
	for _, a := range args {
		b = append(b, a...)
		b = append(b, 0)
	}
	return b
}

// decodeArgs reads argCnt length bytes followed by that many arguments.
// Splitting follows the length bytes; a trailing NUL inside an argument is
// tolerated (some implementations omit it from the length), so both wire
// variants decode.
// decodeArgs slices the argument strings out of buf using the lengths
// parsed from the request's arg_len table (an optional trailing NUL, sent
// by some devices, is trimmed).
func decodeArgs(buf []byte, lens []int) ([]string, error) {
	args := make([]string, len(lens))
	off := 0
	for i, l := range lens {
		if off+l > len(buf) {
			return nil, fmt.Errorf("argument %d truncated: need %d bytes at offset %d, have %d", i+1, l, off, len(buf)-off)
		}
		a := buf[off : off+l]
		off += l
		if n := len(a); n > 0 && a[n-1] == 0 {
			a = a[:n-1]
		}
		args[i] = string(a)
	}
	return args, nil
}

// argsWireSize returns how many bytes decodeArgs consumes for argCnt
// arguments in buf (length list plus argument bytes).
func argsWireSize(buf []byte, argCnt int) int {
	if argCnt <= 0 || len(buf) < argCnt {
		return argCnt
	}
	off := argCnt
	for i := 0; i < argCnt; i++ {
		off += int(buf[i])
	}
	return off
}
