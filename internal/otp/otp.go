// Package otp implements TOTP (RFC 6238) with the HMAC-SHA1 profile used
// by every authenticator app, plus secret provisioning. Verification
// accepts a +/-1 step window to tolerate clock skew and typing time.
package otp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Step is the TOTP time step in seconds (RFC 6238 section 5.2).
const Step = 30

// digits keeps codes compatible with authenticator apps.
const digits = 6

var encoder = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret returns a new random 20-byte secret, base32 encoded —
// the form authenticator apps expect in otpauth:// URLs.
func GenerateSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("otp: secret: %w", err)
	}
	return encoder.EncodeToString(raw), nil
}

// Code computes the TOTP code for secret at unix time t.
func Code(secret string, t int64) (string, error) {
	key, err := encoder.DecodeString(strings.ToUpper(strings.ReplaceAll(secret, " ", "")))
	if err != nil {
		return "", fmt.Errorf("otp: bad secret: %w", err)
	}
	mac := hmac.New(sha1.New, key)
	binary.Write(mac, binary.BigEndian, uint64(t/Step)) //nolint:errcheck // never fails
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", bin%1_000_000), nil
}

// Verify reports whether code is valid for secret at now, allowing one
// step of drift in either direction. Comparison is constant time.
func Verify(secret, code string, now time.Time) bool {
	code = strings.TrimSpace(code)
	if len(code) != digits {
		return false
	}
	t := now.Unix()
	for _, drift := range []int64{0, -1, 1} {
		want, err := Code(secret, t+drift*Step)
		if err != nil {
			return false
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// URI builds the otpauth:// provisioning URI for authenticator apps.
func URI(secret, account, issuer string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&digits=%d&period=%d",
		url.PathEscape(issuer), url.PathEscape(account), url.QueryEscape(secret),
		url.QueryEscape(issuer), digits, Step)
}
