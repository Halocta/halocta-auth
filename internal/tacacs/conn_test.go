package tacacs

import (
	"errors"
	"io"
	"net"
	"testing"
)

// onceWriter accepts one Write and fails the next.
type onceWriter struct {
	w      io.Writer
	writes int
}

func (o *onceWriter) Write(p []byte) (int, error) {
	o.writes++
	if o.writes > 1 {
		return 0, errors.New("header and body written separately")
	}
	return o.w.Write(p)
}

// A packet leaves in one write. Cisco ASA 9.1 reads a reply with a single
// recv() and rejects it with a data-length error when the body is not in
// the same segment as the header, whatever the reply says.
func TestWritePacketIsOneWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()

	key := []byte("s3cret")
	sender := &Conn{RW: struct {
		io.Reader
		io.Writer
	}{a, &onceWriter{w: a}}, Key: key}
	receiver := &Conn{RW: b, Key: key}
	body := (&AuthenReply{
		Status: AuthenStatusGetPass, Flags: AuthenReplyFlagNOECHO, ServerMsg: "Password: ",
	}).Encode()
	sent := Header{Major: VersionMajor, Type: TypeAuthen, SeqNo: 2, SessionID: 0xDEADBEEF}

	done := make(chan error, 1)
	go func() { done <- sender.WritePacket(sent, body) }()
	gotHeader, gotBody, err := receiver.ReadPacket()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("write: %v", err)
	}
	if gotHeader.Length != uint32(len(body)) || gotHeader.SeqNo != sent.SeqNo || gotHeader.SessionID != sent.SessionID {
		t.Errorf("header = %+v, want length %d seq %d session %#x", gotHeader, len(body), sent.SeqNo, sent.SessionID)
	}
	if string(gotBody) != string(body) {
		t.Errorf("body = % x, want % x", gotBody, body)
	}
}
