// Package mschap implements the MS-CHAPv2 primitives from RFC 2759 needed
// to verify responses against an NT-hash credential mirror and to produce
// the MS-CHAP2-Success value returned to the device.
package mschap

import (
	"bytes"
	"crypto/des"
	"crypto/sha1"
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/md4"
)

// desExpandKey turns 7 bytes of key material into the 8 bytes DES takes:
// the 56 bits in a row, with the place of a parity bit after every seven
// (RFC 2759, Expand). DES ignores that bit, but the 56 have to be in their
// places — a zero byte appended leaves a different key.
func desExpandKey(k []byte) []byte {
	return []byte{
		k[0] & 0xfe,
		(k[0]<<7 | k[1]>>1) & 0xfe,
		(k[1]<<6 | k[2]>>2) & 0xfe,
		(k[2]<<5 | k[3]>>3) & 0xfe,
		(k[3]<<4 | k[4]>>4) & 0xfe,
		(k[4]<<3 | k[5]>>5) & 0xfe,
		(k[5]<<2 | k[6]>>6) & 0xfe,
		(k[6] << 1) & 0xfe,
	}
}

// NtPasswordHash returns MD4(UTF-16LE(password)) — the NT hash.
func NtPasswordHash(password string) []byte {
	utf16 := make([]byte, 0, len(password)*2)
	for _, r := range password {
		if r > 0xFFFF {
			r = 0xFFFD
		}
		utf16 = append(utf16, byte(r), byte(r>>8))
	}
	h := md4.New()
	h.Write(utf16)
	return h.Sum(nil)
}

// HashNtPasswordHash returns MD4(ntHash), used for the success message.
func HashNtPasswordHash(ntHash []byte) []byte {
	h := md4.New()
	h.Write(ntHash)
	return h.Sum(nil)
}

// ChallengeHash returns SHA-1(peerChallenge ‖ authenticatorChallenge ‖
// username) truncated to 8 bytes (RFC 2759 section 8.5.3).
func ChallengeHash(peerChallenge, authenticatorChallenge []byte, username string) []byte {
	h := sha1.New()
	h.Write(peerChallenge)
	h.Write(authenticatorChallenge)
	h.Write([]byte(username))
	return h.Sum(nil)[:8]
}

// desBlock encrypts one 8-byte block with the 7-byte key part.
func desBlock(key7, block []byte) []byte {
	c, err := des.NewCipher(desExpandKey(key7))
	if err != nil {
		panic(fmt.Sprintf("mschap: des key: %v", err))
	}
	out := make([]byte, 8)
	c.Encrypt(out, block)
	return out
}

// ChallengeResponse produces the 24-byte challenge response from a 21-byte
// key stream (RFC 2759 section 8.5.1).
func ChallengeResponse(challenge, keyStream21 []byte) []byte {
	var out []byte
	for i := 0; i < 3; i++ {
		out = append(out, desBlock(keyStream21[i*7:(i+1)*7], challenge)...)
	}
	return out
}

// NtChallengeResponse computes the 24-byte NT response for an 8-byte
// challenge and an NT hash: the hash is zero-padded to 21 bytes.
func NtChallengeResponse(challenge, ntHash []byte) []byte {
	padded := make([]byte, 21)
	copy(padded, ntHash)
	return ChallengeResponse(challenge, padded)
}

// VerifyNTResponse checks a peer's 24-byte NT response against the NT hash.
func VerifyNTResponse(ntHash, authenticatorChallenge, peerChallenge []byte, username string, ntResponse []byte) bool {
	if len(ntHash) != 16 || len(authenticatorChallenge) != 16 || len(peerChallenge) != 16 || len(ntResponse) != 24 {
		return false
	}
	ch8 := ChallengeHash(peerChallenge, authenticatorChallenge, username)
	want := NtChallengeResponse(ch8, ntHash)
	return bytes.Equal(want, ntResponse)
}

// RFC 2759 section 8.7's magic constants, as it spells them.
var (
	magic1 = []byte("Magic server to client signing constant")
	magic2 = []byte("Pad to make it do more than one iteration")
)

// GenerateAuthenticatorResponse produces the "S=<hex>" authenticator
// response sent back in MS-CHAP2-Success (RFC 2759 section 8.7): the
// supplicant checks it to know the server holds the password.
//
// It is SHA1 of SHA1(passwordHashHash ‖ NTResponse ‖ Magic1) whole, then the
// 8-octet ChallengeHash, then Magic2. The ChallengeHash is the same one as
// for the response — SHA1(peer ‖ authenticator ‖ username) cut to 8 octets,
// with the username as it is: neither the challenge nor the username goes
// in raw. (Checked against an exchange wpa_supplicant 2.10 and FreeRADIUS
// 3.2.7 agreed on; see TestAgainstWpaSupplicant.)
func GenerateAuthenticatorResponse(passwordHashHash, ntResponse, peerChallenge, authenticatorChallenge []byte, username string) string {
	h1 := sha1.New()
	h1.Write(passwordHashHash)
	h1.Write(ntResponse)
	h1.Write(magic1)

	h2 := sha1.New()
	h2.Write(h1.Sum(nil))
	h2.Write(ChallengeHash(peerChallenge, authenticatorChallenge, username))
	h2.Write(magic2)
	return "S=" + toUpper(hex.EncodeToString(h2.Sum(nil)))
}

func toUpper(s string) string {
	out := []byte(s)
	for i := range out {
		if out[i] >= 'a' && out[i] <= 'z' {
			out[i] -= 'a' - 'A'
		}
	}
	return string(out)
}

// VerifySuccessMessage recomputes the authenticator response from a
// cleartext-derivable password-hash-hash and compares it to the message the
// server received, closing the loop in tests.
func VerifySuccessMessage(passwordHashHash, ntResponse, peerChallenge, authenticatorChallenge []byte, username, message string) bool {
	return GenerateAuthenticatorResponse(passwordHashHash, ntResponse, peerChallenge, authenticatorChallenge, username) == message
}
