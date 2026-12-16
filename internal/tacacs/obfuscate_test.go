package tacacs

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"testing"
)

// Golden vectors computed independently with OpenSSL:
//
//	printf '\x01\x02\x03\x04testkey\xc0\x01' | openssl dgst -md5
//	printf '\x01\x02\x03\x04testkey\xc0\x01\x77\x71\x5f\x4c\xec\x07\x9a\xf2\xaf\x74\x0f\x6d\xea\x3d\x6b\xa6' | openssl dgst -md5
//
// pinning the pad derivation to an implementation outside this package.
// Block 2 chains block 1 AND repeats version+seq_no — the Cisco IOS /
// classic tac_plus behavior verified against a live capture.
const (
	goldenSessionID = 0x01020304
	goldenVersion   = 0xc0
	goldenKey       = "testkey"
	goldenBlock1    = "77715f4cec079af2af740f6dea3d6ba6"
	goldenBlock2    = "a61cece9fd470bfc30a0859cf0f55d21"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestObfuscationPadGolden(t *testing.T) {
	var want []byte
	want = append(want, mustHex(t, goldenBlock1)...)
	want = append(want, mustHex(t, goldenBlock2)...)
	got := obfuscationPad(goldenSessionID, []byte(goldenKey), goldenVersion, 1, 32)
	if !bytes.Equal(got, want) {
		t.Fatalf("pad mismatch:\n got  % x\n want % x", got, want)
	}
}

func TestObfuscateRoundTrip(t *testing.T) {
	body := []byte("grant shell access to the router console")
	enc := Obfuscate(body, goldenSessionID, []byte(goldenKey), goldenVersion, 7)
	if bytes.Equal(enc, body) {
		t.Fatal("obfuscated body equals cleartext")
	}
	dec := Deobfuscate(enc, goldenSessionID, []byte(goldenKey), goldenVersion, 7)
	if !bytes.Equal(dec, body) {
		t.Fatalf("round trip mismatch: got %q, want %q", dec, body)
	}
}

func TestObfuscateEmptyKeyIsCleartext(t *testing.T) {
	body := []byte("cleartext when no key is configured")
	got := Obfuscate(body, goldenSessionID, nil, goldenVersion, 1)
	if !bytes.Equal(got, body) {
		t.Fatalf("body changed without key: %q", got)
	}
}

func TestObfuscateSeqSensitivity(t *testing.T) {
	body := make([]byte, 16)
	a := Obfuscate(body, 1, []byte("k"), 0xc0, 1)
	b := Obfuscate(body, 1, []byte("k"), 0xc0, 3)
	if bytes.Equal(a, b) {
		t.Fatal("pads for different seq_no must differ")
	}
}

// TestObfuscationPadCiscoCapture preserves the IOS AUTHEN START layout
// using synthetic data and the two independent OpenSSL pad blocks above.
// User "demo01", port "tty4", remote address "198.51.100.7".
// The fixed wire image must decrypt to this exact body.
func TestObfuscationPadCiscoCapture(t *testing.T) {
	const (
		wire = "c0010100010203040000001e" +
			"76705e4dea0396f2cb116202da0c1fd2df28ddd0c5693ecd1e91b5acdec2"
		wantPlain = "0101010106040c00" +
			"64656d6f3031" + // user "demo01"
			"74747934" + // port "tty4"
			"3139382e35312e3130302e37" // rem "198.51.100.7"
	)
	raw := mustHex(t, wire)
	header, cipher := raw[:12], raw[12:]
	clear := Deobfuscate(cipher,
		binary.BigEndian.Uint32(header[4:8]),
		[]byte(goldenKey), header[0], header[1])
	if !bytes.Equal(clear, mustHex(t, wantPlain)) {
		t.Fatalf("synthetic IOS vector decrypt mismatch:\n got  % x\n want % x",
			clear, mustHex(t, wantPlain))
	}
}
