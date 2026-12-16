package mschap

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// Vectors from the outside the package. The ones made here used to pass
// while the implementation was wrong in two places: examples/radius-client
// derives its answers with this code, so client and server agreed with each
// other and with nobody else. A real supplicant was refused.
//
// These are two MS-CHAPv2 exchanges of wpa_supplicant 2.10 (by eapol_test)
// inside a PEAP tunnel, which FreeRADIUS 3.2.7's own mschap module checked
// and answered: it found the answer right, and the supplicant found the
// server's answer right. User "raduser", password "Drill#2026!".
const (
	supplicantNT   = "1643ce147d1e7b4c62166fbd046b3874"
	supplicantUser = "raduser"
	supplicantPass = "Drill#2026!"
)

const (
	// As RFC 2759 spells them.
	supplicantMagic1 = "Magic server to client signing constant"
	supplicantMagic2 = "Pad to make it do more than one iteration"
)

var supplicantExchanges = []struct{ auth, peer, response string }{
	{
		auth:     "1cdd2c0cc84413a8172e9e33fa9ec500",
		peer:     "85d22ac5b9cbda373170d6560a8e9b12",
		response: "a181150c30be26c252390fd0a90434ede8193dff552e50a8",
	},
	{
		auth:     "73b473092faa0ef6e44638d50de34559",
		peer:     "4c7d4819863a04cfef723f2559eca6d6",
		response: "b3593f91ad60a567f21e525d3ae86f808516d159add01ea2",
	},
}

func must(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestAgainstWpaSupplicant: the supplicant's answers verify against the NT
// hash of its password — which pins the 7-to-8-byte DES key expansion — and
// the answer the server owes it is the one that supplicant accepted.
func TestAgainstWpaSupplicant(t *testing.T) {
	if got := hex.EncodeToString(NtPasswordHash(supplicantPass)); got != supplicantNT {
		t.Fatalf("NT hash of the password = %s, want %s", got, supplicantNT)
	}
	nt := must(t, supplicantNT)
	for i, ex := range supplicantExchanges {
		auth, peer, response := must(t, ex.auth), must(t, ex.peer), must(t, ex.response)
		if !VerifyNTResponse(nt, auth, peer, supplicantUser, response) {
			t.Errorf("exchange %d: the supplicant's answer does not verify", i)
		}
		if VerifyNTResponse(nt, auth, peer, "RADUSER", response) {
			t.Errorf("exchange %d: verified with the username in another case: the challenge hash takes it as it is", i)
		}
	}

	// What FreeRADIUS answered to the first exchange, which the supplicant
	// took as proof of the password.
	ex := supplicantExchanges[0]
	auth, peer, response := must(t, ex.auth), must(t, ex.peer), must(t, ex.response)
	const accepted = "S=9714FECB0B4FE12FCE5ED669B936FF662913AFA6"
	if got := GenerateAuthenticatorResponse(HashNtPasswordHash(nt), response, peer, auth, supplicantUser); got != accepted {
		t.Errorf("the server's answer = %s, want the one the supplicant accepted: %s", got, accepted)
	}
	if string(magic1) != supplicantMagic1 || string(magic2) != supplicantMagic2 {
		t.Errorf("the magic constants are %q and %q", magic1, magic2)
	}
}

// TestDESKeyExpansion: the 56 bits of a 7-byte key land, in a row, in the 56
// key places of the 8 bytes — the top seven bits of each — as DES reads them.
func TestDESKeyExpansion(t *testing.T) {
	got := desExpandKey([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD})
	// The bits in a row: 00000001 00100011 01000101 01100111 10001001 10101011 11001101,
	// taken seven at a time for the top seven bits of each byte:
	// 0000000 | 1001000 | 1101000 | 0101100 | 1111000 | 1001010 | 1010111 | 1001101.
	want := []byte{0x00, 0x90, 0xD0, 0xAC, 0x78, 0x4C, 0xAE, 0x9A}
	for i := range want {
		if got[i]&0xfe != want[i]&0xfe {
			t.Fatalf("byte %d = %#02x, want %#02x (key bits misplaced): %#x", i, got[i], want[i], got)
		}
	}
	// An appended zero byte, which is what stood here, is another key.
	if bytes.Equal(got, append([]byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD}, 0)) {
		t.Fatal("the key is the seven bytes with a zero appended")
	}
}
