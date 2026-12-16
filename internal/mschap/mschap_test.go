package mschap

import (
	"encoding/hex"
	"testing"
)

// Well-known NT hashes pinning the MD4/UTF-16LE implementation.
func TestNtPasswordHashKnownVectors(t *testing.T) {
	cases := []struct {
		password string
		want     string
	}{
		// The canonical empty-password NT hash.
		{"", "31d6cfe0d16ae931b73c59d7e0c089c0"},
		// Canonical hash of "password", widely used in NTLM documentation.
		{"password", "8846f7eaee8fb117ad06bdd830b7586c"},
	}
	for _, tc := range cases {
		if got := hex.EncodeToString(NtPasswordHash(tc.password)); got != tc.want {
			t.Errorf("NtPasswordHash(%q) = %s, want %s", tc.password, got, tc.want)
		}
	}
}

func TestMSCHAPv2VerifyRoundTrip(t *testing.T) {
	const (
		username = "alice"
		password = "wonderland1"
		authChal = "0123456789abcdef0123456789abcdef"
		peerChal = "fedcba9876543210fedcba9876543210"
	)
	ntHash := NtPasswordHash(password)
	a, _ := hex.DecodeString(authChal)
	p, _ := hex.DecodeString(peerChal)

	// The peer derives the same 8-byte challenge and 24-byte response.
	ch8 := ChallengeHash(p, a, username)
	response := NtChallengeResponse(ch8, ntHash)

	if !VerifyNTResponse(ntHash, a, p, username, response) {
		t.Fatal("correct response rejected")
	}
	if VerifyNTResponse(NtPasswordHash("wrong"), a, p, username, response) {
		t.Fatal("wrong password accepted")
	}
	// Username is mixed into the challenge hash, so a different user name
	// must fail.
	if VerifyNTResponse(ntHash, a, p, "bob", response) {
		t.Fatal("different username accepted")
	}
	// Length violations fail closed.
	if VerifyNTResponse(ntHash, a[:8], p, username, response) {
		t.Fatal("short authenticator challenge accepted")
	}
	if VerifyNTResponse(ntHash, a, p, username, response[:20]) {
		t.Fatal("short response accepted")
	}
}

func TestGenerateAuthenticatorResponseLoop(t *testing.T) {
	const username = "alice"
	ntHash := NtPasswordHash("wonderland1")
	a := []byte("authenticator-ch") // 16 bytes
	p := []byte("peer-challenge-16")[:16]
	response := NtChallengeResponse(ChallengeHash(p, a, username), ntHash)

	msg := GenerateAuthenticatorResponse(HashNtPasswordHash(ntHash), response, p, a, username)
	if len(msg) != 42 || msg[0] != 'S' || msg[1] != '=' { // "S=" + 40 hex
		t.Fatalf("message shape wrong: %q", msg)
	}
	if !VerifySuccessMessage(HashNtPasswordHash(ntHash), response, p, a, username, msg) {
		t.Fatal("success message does not verify")
	}
	if VerifySuccessMessage(HashNtPasswordHash(NtPasswordHash("x")), response, p, a, username, msg) {
		t.Fatal("success message verified with wrong password-hash-hash")
	}
}
