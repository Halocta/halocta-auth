package tacacs

import (
	"encoding/binary"
	"fmt"
)

// AcctFlags mark the accounting record type. START and STOP are mutually
// exclusive; WATCHDOG marks an interim update.
type AcctFlags byte

const (
	AcctFlagStart    AcctFlags = 0x02
	AcctFlagStop     AcctFlags = 0x04
	AcctFlagWatchdog AcctFlags = 0x08
)

// AcctStatus is the status of an accounting REPLY.
type AcctStatus byte

const (
	AcctStatusSuccess AcctStatus = 1    // accounted
	AcctStatusError   AcctStatus = 2    // error during accounting
	AcctStatusFail    AcctStatus = 0x21 // accounting not attempted
)

// AcctRequest is the accounting REQUEST body (RFC 8907 section 7.1). Args
// typically include "task_id", "start_time"/"stop_time", "elapsed_time",
// "cmd" and "service".
type AcctRequest struct {
	Flags   AcctFlags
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
func (r *AcctRequest) Encode() []byte {
	total := 8 + len(r.User) + len(r.Port) + len(r.RemAddr) + len(r.Args)
	for _, a := range r.Args {
		total += len(a) + 1
	}
	b := make([]byte, 8, total)
	b[0] = byte(r.Flags)
	b[1] = byte(r.Method)
	b[2] = byte(r.PrivLvl)
	b[3] = byte(r.Type)
	b[4] = byte(r.Service)
	b[5] = byte(len(r.User))
	b[6] = byte(len(r.Port))
	b[7] = byte(len(r.RemAddr))
	// arg_cnt directly follows rem_addr per RFC 8907 section 5.3.1
	b = append(b, byte(len(r.Args)))
	// RFC 8907 section 5.1: arg_len table precedes the variable fields.
	b = appendArgLengths(b, r.Args)
	b = append(b, r.User...)
	b = append(b, r.Port...)
	b = append(b, r.RemAddr...)
	b = appendArgs(b, r.Args)
	return b
}

// DecodeAcctRequest parses an accounting REQUEST body.
func DecodeAcctRequest(body []byte) (*AcctRequest, error) {
	if len(body) < 9 {
		return nil, fmt.Errorf("tacacs: acct request too short: %d bytes", len(body))
	}
	r := &AcctRequest{
		Flags:   AcctFlags(body[0]),
		Method:  AuthenMethod(body[1]),
		PrivLvl: PrivLevel(body[2]),
		Type:    AuthenType(body[3]),
		Service: AuthenService(body[4]),
	}
	userLen, portLen, remLen := int(body[5]), int(body[6]), int(body[7])
	argCnt := int(body[8])
	if len(body) < 9+argCnt {
		return nil, fmt.Errorf("tacacs: acct request: arg_len table truncated")
	}
	argLens := make([]int, argCnt)
	for i := range argLens {
		argLens[i] = int(body[9+i])
	}
	fields, rest, err := splitFixed(body[9+argCnt:], userLen, portLen, remLen)
	if err != nil {
		return nil, fmt.Errorf("tacacs: acct request: %w", err)
	}
	r.User, r.Port, r.RemAddr = fields[0], fields[1], fields[2]
	args, err := decodeArgs(rest, argLens)
	if err != nil {
		return nil, fmt.Errorf("tacacs: acct request: %w", err)
	}
	r.Args = args
	return r, nil
}

// AcctReply is the accounting REPLY body: message/data lengths come before
// the status byte, unlike the other reply types.
type AcctReply struct {
	Status    AcctStatus
	ServerMsg string
	Data      []byte
}

// Encode marshals the body.
func (r *AcctReply) Encode() []byte {
	b := make([]byte, 5, 5+len(r.ServerMsg)+len(r.Data))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(r.ServerMsg)))
	binary.BigEndian.PutUint16(b[2:4], uint16(len(r.Data)))
	b[4] = byte(r.Status)
	b = append(b, r.ServerMsg...)
	b = append(b, r.Data...)
	return b
}

// DecodeAcctReply parses an accounting REPLY body.
func DecodeAcctReply(body []byte) (*AcctReply, error) {
	if len(body) < 5 {
		return nil, fmt.Errorf("tacacs: acct reply too short: %d bytes", len(body))
	}
	msgLen := int(binary.BigEndian.Uint16(body[0:2]))
	dataLen := int(binary.BigEndian.Uint16(body[2:4]))
	if got, want := len(body), 5+msgLen+dataLen; got != want {
		return nil, fmt.Errorf("tacacs: acct reply length mismatch: body %d bytes, fields need %d", got, want)
	}
	return &AcctReply{
		ServerMsg: string(body[5 : 5+msgLen]),
		Data:      append([]byte(nil), body[5+msgLen:]...),
		Status:    AcctStatus(body[4]),
	}, nil
}
