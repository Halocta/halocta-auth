package tacacs

import (
	"encoding/binary"
	"fmt"
)

// AuthenAction is the action of an authentication START.
type AuthenAction byte

const (
	AuthenLogin    AuthenAction = 1 // login
	AuthenPass     AuthenAction = 2 // change password (re-authenticate)
	AuthenSendPass AuthenAction = 3 // deprecated, not served
	AuthenChpass   AuthenAction = 4 // change password
)

// PrivLevel is the TACACS+ privilege level, 0 (least) through 15 (root).
type PrivLevel byte

const (
	PrivMin  PrivLevel = 0
	PrivUser PrivLevel = 1
	PrivRoot PrivLevel = 15
)

// AuthenType is the authentication method.
type AuthenType byte

const (
	AuthenTypeNotSet   AuthenType = 0
	AuthenTypeASCII    AuthenType = 1 // interactive, multi-round
	AuthenTypePAP      AuthenType = 2 // password in START data
	AuthenTypeCHAP     AuthenType = 3
	AuthenTypeARAP     AuthenType = 4 // deprecated
	AuthenTypeMSCHAP   AuthenType = 5
	AuthenTypeMSCHAPV2 AuthenType = 6
)

// AuthenService is the service requesting authentication.
type AuthenService byte

const (
	AuthenServiceNone    AuthenService = 0
	AuthenServiceLogin   AuthenService = 1
	AuthenServiceEnable  AuthenService = 2
	AuthenServicePPP     AuthenService = 3
	AuthenServiceARAP    AuthenService = 4 // deprecated
	AuthenServicePT      AuthenService = 5
	AuthenServiceRcmd    AuthenService = 6
	AuthenServiceX25     AuthenService = 7
	AuthenServiceNASI    AuthenService = 8
	AuthenServiceFwProxy AuthenService = 9
)

// AuthenStatus is the status of an authentication REPLY.
type AuthenStatus byte

const (
	AuthenStatusPass    AuthenStatus = 1    // accepted
	AuthenStatusFail    AuthenStatus = 2    // rejected
	AuthenStatusGetData AuthenStatus = 3    // ask user for data
	AuthenStatusGetUser AuthenStatus = 4    // ask user for username
	AuthenStatusGetPass AuthenStatus = 5    // ask user for password
	AuthenStatusRestart AuthenStatus = 6    // device should restart exchange
	AuthenStatusError   AuthenStatus = 7    // server error
	AuthenStatusFollow  AuthenStatus = 0x21 // redirect to another server
)

// AuthenReplyFlagNOECHO asks the device not to echo the user's input.
const AuthenReplyFlagNOECHO byte = 0x01

// AuthenContinueFlagAbort marks a login aborted by the user.
const AuthenContinueFlagAbort byte = 0x01

// AuthenStart is the authentication START body (RFC 8907 section 5.4.2).
// For PAP the password is carried in Data; for CHAP-style methods Data packs
// password plus method-specific challenge/response material.
type AuthenStart struct {
	Action  AuthenAction
	PrivLvl PrivLevel
	Type    AuthenType
	Service AuthenService
	User    string
	Port    string
	RemAddr string
	Data    []byte
}

// Encode marshals the body.
func (s *AuthenStart) Encode() []byte {
	b := make([]byte, 8, 8+len(s.User)+len(s.Port)+len(s.RemAddr)+len(s.Data))
	b[0] = byte(s.Action)
	b[1] = byte(s.PrivLvl)
	b[2] = byte(s.Type)
	b[3] = byte(s.Service)
	b[4] = byte(len(s.User))
	b[5] = byte(len(s.Port))
	b[6] = byte(len(s.RemAddr))
	b[7] = byte(len(s.Data))
	b = append(b, s.User...)
	b = append(b, s.Port...)
	b = append(b, s.RemAddr...)
	b = append(b, s.Data...)
	return b
}

// DecodeAuthenStart parses an authentication START body.
func DecodeAuthenStart(body []byte) (*AuthenStart, error) {
	if len(body) < 8 {
		return nil, fmt.Errorf("tacacs: authen start too short: %d bytes", len(body))
	}
	s := &AuthenStart{
		Action:  AuthenAction(body[0]),
		PrivLvl: PrivLevel(body[1]),
		Type:    AuthenType(body[2]),
		Service: AuthenService(body[3]),
	}
	userLen, portLen, remLen, dataLen := int(body[4]), int(body[5]), int(body[6]), int(body[7])
	if got, want := len(body), 8+userLen+portLen+remLen+dataLen; got != want {
		return nil, fmt.Errorf("tacacs: authen start length mismatch: body %d bytes, fields need %d", got, want)
	}
	off := 8
	s.User = string(body[off : off+userLen])
	off += userLen
	s.Port = string(body[off : off+portLen])
	off += portLen
	s.RemAddr = string(body[off : off+remLen])
	off += remLen
	s.Data = append([]byte(nil), body[off:]...)
	return s, nil
}

// AuthenContinue is the device's answer to a GETUSER/GETPASS/GETDATA reply.
type AuthenContinue struct {
	UserMsg string
	Data    []byte
	Abort   bool
}

// Encode marshals the body.
func (c *AuthenContinue) Encode() []byte {
	b := make([]byte, 5, 5+len(c.UserMsg)+len(c.Data))
	binary.BigEndian.PutUint16(b[0:2], uint16(len(c.UserMsg)))
	binary.BigEndian.PutUint16(b[2:4], uint16(len(c.Data)))
	if c.Abort {
		b[4] = AuthenContinueFlagAbort
	}
	b = append(b, c.UserMsg...)
	b = append(b, c.Data...)
	return b
}

// DecodeAuthenContinue parses an authentication CONTINUE body.
func DecodeAuthenContinue(body []byte) (*AuthenContinue, error) {
	if len(body) < 5 {
		return nil, fmt.Errorf("tacacs: authen continue too short: %d bytes", len(body))
	}
	msgLen := int(binary.BigEndian.Uint16(body[0:2]))
	dataLen := int(binary.BigEndian.Uint16(body[2:4]))
	if got, want := len(body), 5+msgLen+dataLen; got != want {
		return nil, fmt.Errorf("tacacs: authen continue length mismatch: body %d bytes, fields need %d", got, want)
	}
	return &AuthenContinue{
		UserMsg: string(body[5 : 5+msgLen]),
		Data:    append([]byte(nil), body[5+msgLen:]...),
		Abort:   body[4]&AuthenContinueFlagAbort != 0,
	}, nil
}

// AuthenReply is the server's answer to a START or CONTINUE.
type AuthenReply struct {
	Status    AuthenStatus
	Flags     byte
	ServerMsg string
	Data      []byte
}

// Encode marshals the body.
func (r *AuthenReply) Encode() []byte {
	b := make([]byte, 6, 6+len(r.ServerMsg)+len(r.Data))
	b[0] = byte(r.Status)
	b[1] = r.Flags
	binary.BigEndian.PutUint16(b[2:4], uint16(len(r.ServerMsg)))
	binary.BigEndian.PutUint16(b[4:6], uint16(len(r.Data)))
	b = append(b, r.ServerMsg...)
	b = append(b, r.Data...)
	return b
}

// DecodeAuthenReply parses an authentication REPLY body.
func DecodeAuthenReply(body []byte) (*AuthenReply, error) {
	if len(body) < 6 {
		return nil, fmt.Errorf("tacacs: authen reply too short: %d bytes", len(body))
	}
	msgLen := int(binary.BigEndian.Uint16(body[2:4]))
	dataLen := int(binary.BigEndian.Uint16(body[4:6]))
	if got, want := len(body), 6+msgLen+dataLen; got != want {
		return nil, fmt.Errorf("tacacs: authen reply length mismatch: body %d bytes, fields need %d", got, want)
	}
	return &AuthenReply{
		Status:    AuthenStatus(body[0]),
		Flags:     body[1],
		ServerMsg: string(body[6 : 6+msgLen]),
		Data:      append([]byte(nil), body[6+msgLen:]...),
	}, nil
}
