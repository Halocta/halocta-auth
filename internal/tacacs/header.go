// Package tacacs implements the TACACS+ protocol codec (RFC 8907): packet
// header framing, MD5-pad body obfuscation and the authentication,
// authorization and accounting body types. It is wire-compatible with
// tac_plus and the major switch/router implementations.
package tacacs

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Protocol constants from RFC 8907 section 4.3.
const (
	VersionMajor = 12

	// VersionMinorPlain is minor version 0: classic TACACS+ over TCP with
	// MD5-pad body obfuscation.
	VersionMinorPlain = 0
	// VersionMinorTLS is minor version 1: connection is protected by TLS.
	VersionMinorTLS = 1
)

// PacketType identifies the packet body carried after the header.
type PacketType byte

const (
	TypeAuthen PacketType = 1 // authentication
	TypeAuthor PacketType = 2 // authorization
	TypeAcct   PacketType = 3 // accounting
)

func (t PacketType) String() string {
	switch t {
	case TypeAuthen:
		return "AUTHEN"
	case TypeAuthor:
		return "AUTHOR"
	case TypeAcct:
		return "ACCT"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", byte(t))
	}
}

// Header flags.
const (
	// FlagUnencrypted is TAC_PLUS_UNENCRYPTED_FLAG (RFC 8907 section 4.3):
	// when SET the body is cleartext; when CLEAR the body is obfuscated
	// with the shared key. (An earlier release inverted this polarity —
	// caught by a live Cisco IOS interop test.)
	FlagUnencrypted byte = 0x01
	// FlagSingleConnect announces that the connection may be kept open and
	// multiplexed across sessions instead of one connection per session.
	FlagSingleConnect byte = 0x02
)

// HeaderSize is the fixed size of a TACACS+ packet header.
const HeaderSize = 12

// MaxBodySize caps a single packet body. RFC 8907 section 4.3 recommends
// implementations reject bodies over 1 MB.
const MaxBodySize = 1 << 20

// Header is the 12-byte TACACS+ packet header.
type Header struct {
	Major     byte
	Minor     byte
	Type      PacketType
	SeqNo     byte
	Flags     byte
	SessionID uint32
	Length    uint32
}

// Version returns the combined version byte (major<<4 | minor) as used on
// the wire and in the MD5 pad derivation.
func (h Header) Version() byte { return h.Major<<4 | h.Minor }

// Marshal encodes the header.
func (h Header) Marshal() []byte {
	b := make([]byte, HeaderSize)
	b[0] = h.Version()
	b[1] = byte(h.Type)
	b[2] = h.SeqNo
	b[3] = h.Flags
	binary.BigEndian.PutUint32(b[4:8], h.SessionID)
	binary.BigEndian.PutUint32(b[8:12], h.Length)
	return b
}

// ParseHeader decodes and validates a 12-byte header.
func ParseHeader(b []byte) (Header, error) {
	if len(b) < HeaderSize {
		return Header{}, fmt.Errorf("tacacs: header too short: %d bytes", len(b))
	}
	h := Header{
		Major:     b[0] >> 4,
		Minor:     b[0] & 0x0f,
		Type:      PacketType(b[1]),
		SeqNo:     b[2],
		Flags:     b[3],
		SessionID: binary.BigEndian.Uint32(b[4:8]),
		Length:    binary.BigEndian.Uint32(b[8:12]),
	}
	if h.Major != VersionMajor {
		return Header{}, fmt.Errorf("tacacs: unsupported major version %d", h.Major)
	}
	switch h.Type {
	case TypeAuthen, TypeAuthor, TypeAcct:
	default:
		return Header{}, fmt.Errorf("tacacs: unknown packet type %d", byte(h.Type))
	}
	if h.Length > MaxBodySize {
		return Header{}, fmt.Errorf("tacacs: body length %d exceeds limit %d", h.Length, MaxBodySize)
	}
	if h.SeqNo == 0 {
		return Header{}, errors.New("tacacs: seq_no must be at least 1")
	}
	return h, nil
}
