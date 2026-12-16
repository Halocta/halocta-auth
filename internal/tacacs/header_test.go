package tacacs

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestHeaderRoundTrip(t *testing.T) {
	want := Header{
		Major:     VersionMajor,
		Minor:     VersionMinorPlain,
		Type:      TypeAuthen,
		SeqNo:     1,
		Flags:     FlagUnencrypted,
		SessionID: 0xDEADBEEF,
		Length:    42,
	}
	got, err := ParseHeader(want.Marshal())
	if err != nil {
		t.Fatalf("ParseHeader: %v", err)
	}
	if got != want {
		t.Fatalf("round trip mismatch: got %+v, want %+v", got, want)
	}
	if v := want.Version(); v != 0xc0 {
		t.Fatalf("Version() = %#x, want 0xc0", v)
	}
}

func TestParseHeaderRejects(t *testing.T) {
	valid := Header{Major: VersionMajor, Minor: VersionMinorPlain, Type: TypeAuthor, SeqNo: 1}.Marshal()

	cases := []struct {
		name string
		mut  func(b []byte)
	}{
		{"short buffer", func(b []byte) { b = b[:6]; _ = b }},
		{"bad major version", func(b []byte) { b[0] = 0x00 }},
		{"unknown packet type", func(b []byte) { b[1] = 9 }},
		{"seq_no zero", func(b []byte) { b[2] = 0 }},
		{"body over limit", func(b []byte) { binary.BigEndian.PutUint32(b[8:12], MaxBodySize+1) }},
	}
	// The short-buffer case needs its own buffer; run it separately.
	if _, err := ParseHeader(valid[:6]); err == nil {
		t.Error("short buffer accepted")
	}
	for _, tc := range cases {
		if tc.name == "short buffer" {
			continue
		}
		b := append([]byte(nil), valid...)
		tc.mut(b)
		if _, err := ParseHeader(b); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

func TestHeaderMarshalLayout(t *testing.T) {
	h := Header{
		Major: VersionMajor, Minor: VersionMinorTLS,
		Type: TypeAcct, SeqNo: 3, Flags: FlagSingleConnect,
		SessionID: 0x01020304, Length: 5,
	}
	b := h.Marshal()
	if !bytes.Equal(b, []byte{0xc1, 3, 3, 0x02, 1, 2, 3, 4, 0, 0, 0, 5}) {
		t.Fatalf("unexpected wire bytes % x", b)
	}
}
