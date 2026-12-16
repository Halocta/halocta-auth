package otp

import (
	"encoding/hex"
	"net/url"
	"testing"
)

func TestPrivacyIDEAEnrollment(t *testing.T) {
	const server = "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQT"
	const response = "Z74W CHAA AEBA GBAF AYDQ QCIK BM"
	// Independently computed with Python hashlib.pbkdf2_hmac.
	const expected = "EEHYRC7XC3RZRGORNJIUWOQAO24YQN43"
	secret, err := TwoStepSecret(server, response)
	if err != nil || secret != expected {
		t.Fatalf("derivation mismatch: %v", err)
	}
	if _, err := TwoStepSecret(server, "Y"+response[1:]); err == nil {
		t.Fatal("accepted damaged phone response")
	}
	u, err := url.Parse(TwoStepURI(server, "ray+zhao@ad", "Halocta Auth"))
	if err != nil || u.Query().Get("secret") != server || u.Query().Get("2step_salt") != "12" || u.Query().Get("2step_difficulty") != "100000" || u.Query().Get("2step_output") != "20" {
		t.Fatal("incorrect QR parameters")
	}
	if server == secret {
		t.Fatal("QR discloses OTP key")
	}
}

// pi-authenticator: test/unit_test/utils/crypto_utils_test.dart, Pwd 1.
func TestPrivacyIDEAClientVector(t *testing.T) {
	server, _ := hex.DecodeString("cc8eedf39a0530ce7f380b9c4bd9743b7943982e")
	want, _ := hex.DecodeString("69b0ea74b17dd5946f57acb88d10b9d0fa7fd440")
	key, err := deriveTwoStepKey(server, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 10000)
	if err != nil || key != encoder.EncodeToString(want) {
		t.Fatal("upstream key derivation vector mismatch")
	}
}
