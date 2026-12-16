package otp

import (
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// privacyIDEA Two Step Enrollment. The QR carries only the server contribution.
// The phone displays base32(SHA1(salt)[:4] || salt) in groups of four.
const (
	phoneBytes = 12
	keyBytes   = 20
	iterations = 100000
)

func TwoStepURI(serverPart, account, issuer string) string {
	return fmt.Sprintf("%s&2step_salt=%d&2step_output=%d&2step_difficulty=%d", URI(serverPart, account, issuer), phoneBytes, keyBytes, iterations)
}

func TwoStepSecret(serverPart, response string) (string, error) {
	server, err := encoder.DecodeString(serverPart)
	if err != nil || len(server) != keyBytes {
		return "", errors.New("invalid server contribution")
	}
	response = strings.ToUpper(strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, response))
	if len(response) != encoder.EncodedLen(4+phoneBytes) {
		return "", errors.New("invalid phone response length")
	}
	raw, err := encoder.DecodeString(response)
	if err != nil {
		return "", errors.New("invalid phone response")
	}
	salt := raw[4:]
	sum := sha1.Sum(salt)
	if subtle.ConstantTimeCompare(sum[:4], raw[:4]) != 1 {
		return "", errors.New("phone response checksum mismatch")
	}
	return deriveTwoStepKey(server, salt, iterations)
}

func deriveTwoStepKey(server, salt []byte, rounds int) (string, error) {
	key, err := pbkdf2.Key(sha1.New, hex.EncodeToString(server), salt, rounds, keyBytes)
	if err != nil {
		return "", err
	}
	return encoder.EncodeToString(key), nil
}
