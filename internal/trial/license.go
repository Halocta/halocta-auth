// Package trial verifies offline authorizations. It never handles signing keys.
package trial

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// PublicKey is set by the trial build. A missing key never grants access.
var PublicKey string

const Prefix = "halocta-trial-v1."
const MaxSize = 4096

var (
	ErrInvalid    = errors.New("invalid trial signature or license")
	ErrInstance   = errors.New("license belongs to another installation")
	ErrFuture     = errors.New("license is not yet valid")
	ErrExpired    = errors.New("license has expired")
	ErrRestricted = errors.New("trial activation or renewal required to add devices or nodes")
	ErrCapacity   = errors.New("trial node limit reached")
)

type Claims struct {
	Customer     string `json:"customer"`
	Installation string `json:"installation"`
	IssuedAt     int64  `json:"issued_at"`
	ExpiresAt    int64  `json:"expires_at"`
	GraceUntil   int64  `json:"grace_until"`
	MaxNodes     int    `json:"max_nodes"`
}

func (c Claims) Validate() error {
	id, err := hex.DecodeString(c.Installation)
	if err != nil || len(id) != 32 || hex.EncodeToString(id) != c.Installation {
		return fmt.Errorf("expected a 64-character lowercase installation ID")
	}
	if c.Customer == "" || strings.TrimSpace(c.Customer) != c.Customer || !utf8.ValidString(c.Customer) || len(c.Customer) > 200 || strings.IndexFunc(c.Customer, unicode.IsControl) >= 0 {
		return fmt.Errorf("invalid customer")
	}
	if c.MaxNodes < 1 || c.MaxNodes > 100000 || c.IssuedAt <= 0 || c.ExpiresAt <= c.IssuedAt || c.GraceUntil < c.ExpiresAt || c.GraceUntil > 253402300799 {
		return fmt.Errorf("invalid license period or node limit")
	}
	return nil
}

type Status struct {
	State        string  `json:"state"`
	Installation string  `json:"installation"`
	Claims       *Claims `json:"claims,omitempty"`
	Nodes        int     `json:"nodes"`
}

func (s Status) CheckGrowth(node bool) error {
	if s.Claims == nil || (s.State != "active" && s.State != "grace") {
		return ErrRestricted
	}
	if node && s.Nodes >= s.Claims.MaxNodes {
		return ErrCapacity
	}
	return nil
}

// Verify authenticates the exact encoded bytes before decoding any claims.
func Verify(raw, publicKey, installation string, now time.Time) (Status, error) {
	s := Status{State: "invalid", Installation: installation}
	if raw == "" {
		s.State = "missing"
		return s, ErrInvalid
	}
	if len(raw) > MaxSize || !strings.HasPrefix(raw, Prefix) {
		return s, ErrInvalid
	}
	data, enc, ok := strings.Cut(raw[len(Prefix):], ".")
	key, err := hex.DecodeString(publicKey)
	if !ok || err != nil || len(key) != ed25519.PublicKeySize {
		return s, ErrInvalid
	}
	b64 := base64.RawURLEncoding.Strict()
	sig, err := b64.DecodeString(enc)
	if err != nil || b64.EncodeToString(sig) != enc || !ed25519.Verify(key, []byte(Prefix+data), sig) {
		return s, ErrInvalid
	}
	payload, err := b64.DecodeString(data)
	var c Claims
	if err != nil || json.Unmarshal(payload, &c) != nil || c.Validate() != nil {
		return s, ErrInvalid
	}
	if c.Installation != installation {
		s.State = "mismatch"
		return s, ErrInstance
	}
	s.Claims = &c
	switch t := now.Unix(); {
	case t < c.IssuedAt:
		s.State = "future"
		return s, ErrFuture
	case t < c.ExpiresAt:
		s.State = "active"
	case t < c.GraceUntil:
		s.State = "grace"
	default:
		s.State = "expired"
		return s, ErrExpired
	}
	return s, nil
}
