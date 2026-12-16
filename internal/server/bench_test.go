package server

import (
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"

	"halocta/internal/acct"
	"halocta/internal/model"
	"halocta/internal/snapshot"
	"halocta/internal/tacacs"
)

// benchClient is tacacs-client's round-trip logic reduced to the pieces a
// device session needs: one PAP login, one exec grant, one command check.
type benchClient struct {
	conn    *tacacs.Conn
	session uint32
	nextSeq byte
}

func (c *benchClient) roundTrip(pt tacacs.PacketType, body []byte) (tacacs.Header, []byte) {
	c.nextSeq += 2
	req := tacacs.Header{
		Major: tacacs.VersionMajor, Minor: tacacs.VersionMinorPlain,
		Type: pt, SeqNo: c.nextSeq - 1, SessionID: c.session,
	}
	if err := c.conn.WritePacket(req, body); err != nil {
		panic(err)
	}
	h, payload, err := c.conn.ReadPacket()
	if err != nil {
		panic(err)
	}
	return h, payload
}

func (c *benchClient) authen(body []byte) tacacs.Header {
	h, p := c.roundTrip(tacacs.TypeAuthen, body)
	r, _ := tacacs.DecodeAuthenReply(p)
	if r.Status != tacacs.AuthenStatusPass && r.Status != tacacs.AuthenStatusGetPass {
		panic("authen status not pass")
	}
	return h
}

// BenchmarkTACACSFullLoop measures one full device session on the loopback:
// TCP dial, PAP authentication, exec authorization, per-command
// authorization and a stop accounting record. The snapshot uses the same
// fixture as the unit tests; the identity params are the fast test ones, so
// this isolates protocol + policy + logging overhead from password-hashing
// cost (which dominates real authentication — see cmd/tacload).
func BenchmarkTACACSFullLoop(b *testing.B) {
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, testConfig(b)); err != nil {
		b.Fatalf("load snapshot: %v", err)
	}
	srv := New("127.0.0.1:0", testKey, mgr, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	sink := &captureSink[model.AuthEvent]{}
	srv.AuthLog = acct.NewWriter(sink, "bench", func(e model.AuthEvent) model.AuthEvent {
		return e
	}, slog.New(slog.NewTextHandler(io.Discard, nil)), 0, 0, 0)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	b.Cleanup(func() { ln.Close() })

	var session atomic.Uint32
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			sid := session.Add(1)
			conn, err := net.Dial("tcp", ln.Addr().String())
			if err != nil {
				b.Fatal(err)
			}
			c := &benchClient{conn: &tacacs.Conn{RW: conn, Key: []byte(testKey)}, session: sid}
			start := &tacacs.AuthenStart{
				Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
				Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
				User: "alice", Port: "bench", Data: []byte("secret"),
			}
			c.authen(start.Encode())
			c.roundTrip(tacacs.TypeAuthor, (&tacacs.AuthorRequest{
				Method: tacacs.AuthenMethodTacacs, PrivLvl: tacacs.PrivUser,
				Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
				User: "alice", Port: "bench",
				Args: []string{"service=shell"},
			}).Encode())
			c.roundTrip(tacacs.TypeAuthor, (&tacacs.AuthorRequest{
				Method: tacacs.AuthenMethodTacacs, PrivLvl: tacacs.PrivUser,
				Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
				User: "alice", Port: "bench",
				Args: []string{"service=shell", "cmd=show", "cmd-arg=version", "cmd-arg=<cr>"},
			}).Encode())
			c.roundTrip(tacacs.TypeAcct, (&tacacs.AcctRequest{
				Flags: tacacs.AcctFlagStop, Method: tacacs.AuthenMethodTacacs,
				PrivLvl: tacacs.PrivUser, Type: tacacs.AuthenTypePAP,
				Service: tacacs.AuthenServiceLogin, User: "alice", Port: "bench",
				Args: []string{"task_id=1", "service=shell", "elapsed_time=5"},
			}).Encode())
			conn.Close()
		}
	})
}
