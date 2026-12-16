package tacacs

import (
	"bytes"
	"fmt"
	"io"
)

// Conn frames TACACS+ packets over a stream (a TCP connection, or a
// net.Pipe in tests) and applies body obfuscation with the shared key.
//
// Sequence handling: odd seq_no travels client→server, even server→client,
// incremented by 1 each packet. A single connection may multiplex sessions
// (identified by session_id), so sequence validation is per session and left
// to the callers; this type only frames and (de)obfuscates.
type Conn struct {
	RW  io.ReadWriter
	Key []byte
	// PreviousKey is the key before Key. While a device's key is being
	// changed — the platform has the new one, the device may still have the
	// old one — a packet is opened with whichever of the two reads. Replies
	// go out with the key the request came in with.
	PreviousKey []byte

	// replyKey is the key the last packet was opened with, when it was not
	// Key; replies to it must use the same one.
	replyKey []byte
	// OpenedWithPrevious says, after ReadPacket, that the packet was sent
	// with PreviousKey: the device has not been given the new key yet.
	OpenedWithPrevious bool
}

// ReadPacket reads one packet; the returned body is deobfuscated unless
// the header's unencrypted flag is set.
func (c *Conn) ReadPacket() (Header, []byte, error) {
	var hdrBuf [HeaderSize]byte
	if _, err := io.ReadFull(c.RW, hdrBuf[:]); err != nil {
		return Header{}, nil, err
	}
	h, err := ParseHeader(hdrBuf[:])
	if err != nil {
		return Header{}, nil, err
	}
	body := make([]byte, h.Length)
	if _, err := io.ReadFull(c.RW, body); err != nil {
		return Header{}, nil, fmt.Errorf("tacacs: body of %d bytes: %w", h.Length, err)
	}
	if h.Flags&FlagUnencrypted == 0 {
		if len(c.PreviousKey) == 0 {
			applyPad(body, h.SessionID, c.Key, h.Version(), h.SeqNo)
			return h, body, nil
		}
		return c.open(h, body)
	}
	return h, body, nil
}

// open deobfuscates a packet that may have been sent with either of the
// two keys. The key is told by whether the body reads as a request once
// opened with it (see Plausible); the key that opened a packet is kept
// for the packets that follow on the connection, and for the replies.
func (c *Conn) open(h Header, wire []byte) (Header, []byte, error) {
	order := [][]byte{c.Key, c.PreviousKey}
	if len(c.replyKey) > 0 {
		// The last packet came in with the other key: that device has not
		// switched, try its key first.
		order = [][]byte{c.replyKey, c.Key}
		if bytes.Equal(c.replyKey, c.Key) {
			order = [][]byte{c.Key, c.PreviousKey}
		}
	}
	for _, key := range order {
		if len(key) == 0 {
			continue
		}
		body := make([]byte, len(wire))
		copy(body, wire)
		applyPad(body, h.SessionID, key, h.Version(), h.SeqNo)
		if Plausible(h, body) {
			c.OpenedWithPrevious = !bytes.Equal(key, c.Key)
			c.replyKey = key
			return h, body, nil
		}
	}
	// Neither key opens it. Hand it over as a connection with one key
	// would: the handler refuses what does not read.
	applyPad(wire, h.SessionID, c.Key, h.Version(), h.SeqNo)
	c.OpenedWithPrevious = false
	c.replyKey = nil
	return h, wire, nil
}

// WritePacket marshals and writes header plus body, obfuscating the body
// unless the header's unencrypted flag is set. The header Length field is
// overwritten with the actual body length.
//
// Header and body go out in one write, so they travel in one TCP segment.
// A client that reads a reply with a single recv() — Cisco ASA 9.1 does —
// sees only the header otherwise and rejects the reply with a data-length
// error, whatever its content.
func (c *Conn) WritePacket(h Header, body []byte) error {
	h.Length = uint32(len(body))
	wire := body
	key := c.Key
	if len(c.replyKey) > 0 {
		// A reply goes back the way its request came in.
		key = c.replyKey
	}
	if h.Flags&FlagUnencrypted == 0 {
		wire = Obfuscate(body, h.SessionID, key, h.Version(), h.SeqNo)
	}
	packet := make([]byte, 0, HeaderSize+len(wire))
	packet = h.Marshal()
	packet = append(packet, wire...)
	_, err := c.RW.Write(packet)
	return err
}

// Plausible says whether body reads as a request with header h: the
// lengths in it add up to exactly its size. A body opened with the wrong
// key is noise, and its lengths almost never do — for an authentication
// start, four length bytes that must sum to one given value, about one
// chance in two billion. It tells which of a device's two keys a packet
// was sent with.
func Plausible(h Header, body []byte) bool {
	switch h.Type {
	case TypeAuthen:
		if h.SeqNo == 1 { // the start of an exchange
			_, err := DecodeAuthenStart(body)
			return err == nil
		}
		_, err := DecodeAuthenContinue(body)
		return err == nil
	case TypeAuthor:
		return plausibleArgs(body, 8)
	case TypeAcct:
		return plausibleArgs(body, 9)
	default:
		return false
	}
}

// plausibleArgs checks the layout authorization and accounting requests
// share: a fixed header of head bytes ending in three field lengths and
// the argument count, then one length per argument, then the fields and
// the arguments — which must use up every byte left.
func plausibleArgs(body []byte, head int) bool {
	if len(body) < head {
		return false
	}
	userLen, portLen, remLen := int(body[head-4]), int(body[head-3]), int(body[head-2])
	table := head + int(body[head-1])
	if len(body) < table {
		return false
	}
	total := userLen + portLen + remLen
	for _, l := range body[head:table] {
		total += int(l)
	}
	return len(body) == table+total
}
