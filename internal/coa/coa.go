// Package coa sends RADIUS Change-of-Authorization Disconnect packets
// (RFC 5176) to network devices: code 40 Disconnect-Request on UDP 3799,
// expecting 41 Disconnect-ACK or 42 Disconnect-NAK.
package coa

import (
	"crypto/md5"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// Command is issued to the node that received a session's accounting.
type Command struct {
	ID        int64     `json:"id"`
	NAS       string    `json:"nas"`
	Username  string    `json:"username"`
	SessionID string    `json:"session_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

type Result struct {
	Status string `json:"status"`
	Error  string `json:"error,omitempty"`
}

// Codes per RFC 3575/5176.
const (
	disconnectRequest = 40
	disconnectACK     = 41
	disconnectNAK     = 42
)

// attr encodes one RADIUS attribute (type, length, value).
func attr(t byte, v string) []byte {
	b := []byte(v)
	out := make([]byte, 0, 2+len(b))
	out = append(out, t, byte(2+len(b)))
	return append(out, b...)
}

// Disconnect asks the NAS to terminate one session. It returns nil when
// the device acknowledges; otherwise an error carrying the outcome class
// (NAK, timeout, unreachable) so callers can log meaningfully.
func Disconnect(nasAddr, secret, username, sessionID string) error {
	if nasAddr == "" {
		return fmt.Errorf("coa: session has no NAS address")
	}
	if secret == "" {
		return fmt.Errorf("coa: device has no RADIUS secret")
	}
	if sessionID == "" || len(sessionID) > 253 || len(username) > 253 {
		return fmt.Errorf("coa: invalid session identifiers")
	}

	attrs := attr(44, sessionID)
	if username != "" {
		attrs = append(attrs, attr(1, username)...)
	}
	return exchange(nasAddr, secret, attrs, disconnectRequest, disconnectACK, disconnectNAK)
}

// Reauthenticate requests a Cisco session reauthentication, selecting one NAS accounting session.
func Reauthenticate(nasAddr, secret, sessionID, station, audit string) error {
	if nasAddr == "" || secret == "" || (len(sessionID) == 0 && audit == "") || len(audit) > 128 || len(sessionID) > 253 || len(station) == 0 || len(station) > 253 {
		return fmt.Errorf("coa: invalid reauthentication target")
	}
	cisco := func(value string) []byte {
		vsa := append([]byte{0, 0, 0, 9}, attr(1, value)...)
		return attr(26, string(vsa))
	}
	attrs := attr(31, station)
	if audit != "" {
		attrs = append(attrs, cisco("audit-session-id="+audit)...)
	} else {
		attrs = append(attrs, attr(44, sessionID)...)
	}
	attrs = append(attrs, cisco("subscriber:command=reauthenticate")...)
	return exchange(nasAddr, secret, attrs, 43, 44, 45)
}
func exchange(nasAddr, secret string, attrs []byte, code, ack, nak byte) error {
	attrs = append(attrs, 55, 6) // Event-Timestamp
	attrs = binary.BigEndian.AppendUint32(attrs, uint32(time.Now().Unix()))
	var id [1]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}

	pktLen := 20 + len(attrs)
	pkt := make([]byte, pktLen)
	pkt[0], pkt[1] = code, id[0]
	binary.BigEndian.PutUint16(pkt[2:4], uint16(pktLen))
	copy(pkt[20:], attrs)
	// RFC 5176 §2.3: the request digest is calculated with a zeroed authenticator.
	h := md5.New()
	h.Write(pkt)
	h.Write([]byte(secret))
	requestAuth := h.Sum(nil)
	copy(pkt[4:20], requestAuth)

	// The registry stores bare NAS addresses; port 3799 is the CoA
	// standard, but an explicit host:port wins (tests, non-standard NAS).
	target := nasAddr
	if _, _, err := net.SplitHostPort(nasAddr); err != nil {
		target = net.JoinHostPort(nasAddr, "3799")
	}
	conn, err := net.DialTimeout("udp", target, 2*time.Second)
	if err != nil {
		return fmt.Errorf("coa: dial %s: %w", nasAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write(pkt); err != nil {
		return fmt.Errorf("coa: send: %w", err)
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("coa: no response from %s: %w", nasAddr, err)
	}
	if n < 20 {
		return fmt.Errorf("coa: short response (%d bytes)", n)
	}
	length := int(binary.BigEndian.Uint16(buf[2:4]))
	if length < 20 || length > n || buf[1] != id[0] {
		return fmt.Errorf("coa: invalid response identifier or length")
	}
	// Verify the reply authenticator: MD5(code+id+len+reqAuth+attrs+secret).
	h.Reset()
	h.Write(buf[:4])
	h.Write(requestAuth)
	h.Write(buf[20:length])
	h.Write([]byte(secret))
	if subtle.ConstantTimeCompare(buf[4:20], h.Sum(nil)) != 1 {
		return fmt.Errorf("coa: response authenticator mismatch")
	}
	switch buf[0] {
	case ack:
		return nil
	case nak:
		return fmt.Errorf("coa: device rejected request (NAK)")
	default:
		return fmt.Errorf("coa: unexpected response code %d", buf[0])
	}
}
