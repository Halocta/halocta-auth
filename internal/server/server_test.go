package server

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"halocta/internal/acct"
	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/ratelimit"
	"halocta/internal/snapshot"
	"halocta/internal/tacacs"
)

const testKey = "demokey"

// fastParams keep the argon2id unit tests quick; hashes produced with them
// verify like any other PHC parameters.
var fastParams = identity.Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 8, KeyLen: 32}

func fastHash(t testing.TB, password string) string {
	t.Helper()
	h, err := identity.HashWith(fastParams, password)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	return h
}

// mfaSecret is shared by all fixtures: deterministic tests.
var mfaSecret = func() string {
	s, _ := otp.GenerateSecret()
	return s
}()

// fixture: alice is a netadmin (priv 15, dangerous commands denied), bob is
// a read-only operator (show only), mallory matches nothing (default deny),
// tina is a netadmin with TOTP enabled.
func testConfig(t testing.TB) model.Config {
	t.Helper()
	priv15, priv1 := 15, 1
	return model.Config{
		Users: []model.User{
			{Username: "alice", Groups: []string{"netadmins"}, Hash: fastHash(t, "secret")},
			{Username: "bob", Groups: []string{"readers"}, Hash: fastHash(t, "readerpass")},
			{Username: "mallory", Hash: fastHash(t, "guess")},
			{Username: "tina", Groups: []string{"netadmins"}, Hash: fastHash(t, "tinapass"), MFASecret: mfaSecret},
		},
		Policies: []model.Policy{
			{
				Name: "netadmins", Priority: 10, Enabled: true, Allow: true,
				Match: model.Match{UserGroups: []string{"netadmins"}, Protocol: "tacacs"},
				Outputs: model.Outputs{
					PrivLvl: &priv15,
					CmdDeny: []string{"conf.*", "delete.*", "erase.*", "format.*", "install.*", "reload.*", "write.*"},
				},
			},
			{
				Name: "readers", Priority: 20, Enabled: true, Allow: true,
				Match:   model.Match{UserGroups: []string{"readers"}},
				Outputs: model.Outputs{PrivLvl: &priv1, CmdAllow: []string{"show.*", "exit"}},
			},
		},
	}
}

func startServer(t *testing.T) net.Addr { return startServerLogged(t, nil) }

// startServerLogged is startServer with an authentication log; nil keeps
// logging off.
func startServerLogged(t *testing.T, authLog *acct.Writer[model.AuthEvent]) net.Addr {
	t.Helper()
	return startServerWithConfig(t, authLog, testConfig(t))
}

func startServerWithConfig(t *testing.T, authLog *acct.Writer[model.AuthEvent], cfg model.Config) net.Addr {
	t.Helper()
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	srv := New("127.0.0.1:0", testKey, mgr, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.AuthLog = authLog
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr()
}

// captureSink keeps what a writer flushes, for tests that assert on
// logged events.
type captureSink[T any] struct {
	mu     sync.Mutex
	events []T
}

func (c *captureSink[T]) Write(_ context.Context, batch []T) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, batch...)
	return nil
}

// wait returns the events once at least n were flushed.
func (c *captureSink[T]) wait(t *testing.T, n int) []T {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Second); ; {
		c.mu.Lock()
		got := len(c.events) >= n
		out := append([]T(nil), c.events...)
		c.mu.Unlock()
		if got {
			return out
		}
		if time.Now().After(deadline) {
			t.Fatalf("logged %d events, want %d", len(out), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// dialLogged is dial against a server whose authentication log writes to
// the returned sink.
func dialLogged(t *testing.T) (*client, *captureSink[model.AuthEvent]) {
	t.Helper()
	sink := &captureSink[model.AuthEvent]{}
	// Batch size 1: an event is flushed as soon as it is recorded.
	log := acct.NewWriter[model.AuthEvent](sink, "test", nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)), 100, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	go log.Start(ctx)
	t.Cleanup(cancel)
	return dialAt(t, startServerLogged(t, log)), sink
}

// client drives one TACACS+ connection, tracking sequence numbers: client
// packets are odd, server replies even, both incremented by one per packet.
type client struct {
	t   *testing.T
	c   *tacacs.Conn
	seq byte
	// plain: bodies are sent unencrypted, as most tests do — the key is
	// then not so much as used. Encrypted, the key opens them, as on a
	// device.
	plain bool
}

func dial(t *testing.T) *client {
	t.Helper()
	return dialAt(t, startServer(t))
}

func dialAt(t *testing.T, addr net.Addr) *client {
	t.Helper()
	return dialKeyed(t, addr, testKey)
}

// dialKeyed is a connection opened with that key: a device on its old
// one, or on its new one.
func dialKeyed(t *testing.T, addr net.Addr, key string) *client {
	t.Helper()
	conn, err := net.Dial("tcp", addr.String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	return &client{t: t, c: &tacacs.Conn{RW: conn, Key: []byte(key)}, plain: true}
}

func (cl *client) roundTrip(pt tacacs.PacketType, session uint32, body []byte) (tacacs.Header, []byte) {
	cl.t.Helper()
	cl.seq += 2
	flags := byte(tacacs.FlagUnencrypted)
	if !cl.plain {
		flags = 0
	}
	req := tacacs.Header{
		Major: tacacs.VersionMajor, Minor: tacacs.VersionMinorPlain,
		Type: pt, SeqNo: cl.seq - 1, Flags: flags, SessionID: session,
	}
	if err := cl.c.WritePacket(req, body); err != nil {
		cl.t.Fatalf("write: %v", err)
	}
	h, resp, err := cl.c.ReadPacket()
	if err != nil {
		cl.t.Fatalf("read: %v", err)
	}
	if h.SessionID != session {
		cl.t.Fatalf("reply session %d, want %d", h.SessionID, session)
	}
	if h.SeqNo != req.SeqNo+1 {
		cl.t.Fatalf("reply seq %d, want %d", h.SeqNo, req.SeqNo+1)
	}
	if cl.plain != (h.Flags&tacacs.FlagUnencrypted != 0) {
		cl.t.Fatal("reply is encrypted iff the request was not")
	}
	return h, resp
}

func (cl *client) authen(session uint32, body []byte) *tacacs.AuthenReply {
	cl.t.Helper()
	_, resp := cl.roundTrip(tacacs.TypeAuthen, session, body)
	reply, err := tacacs.DecodeAuthenReply(resp)
	if err != nil {
		cl.t.Fatalf("DecodeAuthenReply: %v", err)
	}
	return reply
}

func (cl *client) author(session uint32, req *tacacs.AuthorRequest) *tacacs.AuthorResponse {
	cl.t.Helper()
	_, body := cl.roundTrip(tacacs.TypeAuthor, session, req.Encode())
	resp, err := tacacs.DecodeAuthorResponse(body)
	if err != nil {
		cl.t.Fatalf("DecodeAuthorResponse: %v", err)
	}
	return resp
}

func authorReq(user string, args ...string) *tacacs.AuthorRequest {
	return &tacacs.AuthorRequest{
		Method: tacacs.AuthenMethodTacacs, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin,
		User: user, Port: "tty0", Args: args,
	}
}

func TestPAPLogin(t *testing.T) {
	cases := []struct {
		name     string
		user     string
		password string
		want     tacacs.AuthenStatus
	}{
		{"valid credential", "alice", "secret", tacacs.AuthenStatusPass},
		{"wrong password", "alice", "hunter2", tacacs.AuthenStatusFail},
		{"unknown user", "nobody", "secret", tacacs.AuthenStatusFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := dial(t)
			start := &tacacs.AuthenStart{
				Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
				Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
				User: tc.user, Port: "tty0", Data: []byte(tc.password),
			}
			reply := cl.authen(100, start.Encode())
			if reply.Status != tc.want {
				t.Fatalf("status = %d, want %d", reply.Status, tc.want)
			}
		})
	}
}

func TestASCIILoginFlow(t *testing.T) {
	cl := dial(t)
	const session = 200

	start := &tacacs.AuthenStart{
		Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin,
		Port: "tty0", RemAddr: "10.0.0.1",
	}
	if reply := cl.authen(session, start.Encode()); reply.Status != tacacs.AuthenStatusGetUser {
		t.Fatalf("start status = %d, want GETUSER", reply.Status)
	}

	user := &tacacs.AuthenContinue{UserMsg: "alice"}
	if reply := cl.authen(session, user.Encode()); reply.Status != tacacs.AuthenStatusGetPass {
		t.Fatalf("after username status = %d, want GETPASS", reply.Status)
	} else if reply.Flags&tacacs.AuthenReplyFlagNOECHO == 0 {
		t.Error("GETPASS reply missing NOECHO flag")
	}

	pass := &tacacs.AuthenContinue{UserMsg: "secret"}
	if reply := cl.authen(session, pass.Encode()); reply.Status != tacacs.AuthenStatusPass {
		t.Fatalf("after password status = %d, want PASS", reply.Status)
	}
}

func TestPolicyAuthorization(t *testing.T) {
	cases := []struct {
		name string
		user string
		args []string
		want tacacs.AuthorStatus
		priv string // expected priv-lvl arg for shell login, "" to skip
	}{
		{"alice shell login", "alice", []string{"service=shell"}, tacacs.AuthorStatusPassAdd, "15"},
		{"alice show allowed", "alice", []string{"service=shell", "cmd=show version"}, tacacs.AuthorStatusPassAdd, ""},
		{"alice reload denied", "alice", []string{"service=shell", "cmd=reload"}, tacacs.AuthorStatusFail, ""},
		{"alice configure denied", "alice", []string{"service=shell", "cmd=configure terminal"}, tacacs.AuthorStatusFail, ""},
		{"bob shell login low priv", "bob", []string{"service=shell"}, tacacs.AuthorStatusPassAdd, "1"},
		{"bob show allowed", "bob", []string{"service=shell", "cmd=show ip interface"}, tacacs.AuthorStatusPassAdd, ""},
		{"bob ping not on allow list", "bob", []string{"service=shell", "cmd=ping 10.0.0.1"}, tacacs.AuthorStatusFail, ""},
		{"mallory matches nothing", "mallory", []string{"service=shell"}, tacacs.AuthorStatusFail, ""},
		{"non-shell service", "alice", []string{"service=ppp"}, tacacs.AuthorStatusFail, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := dial(t)
			resp := cl.author(300, authorReq(tc.user, tc.args...))
			if resp.Status != tc.want {
				t.Fatalf("status = %d, want %d (msg %q)", resp.Status, tc.want, resp.ServerMsg)
			}
			if tc.priv != "" {
				pairs := tacacs.ParseAVPairs(resp.Args)
				if v, ok := tacacs.Get(pairs, "priv-lvl"); !ok || v != tc.priv {
					t.Errorf("args = %v, want priv-lvl=%s", resp.Args, tc.priv)
				}
			}
		})
	}
}

func TestAccountingStartStop(t *testing.T) {
	cl := dial(t)
	const session = 400
	for _, flags := range []tacacs.AcctFlags{tacacs.AcctFlagStart, tacacs.AcctFlagStop} {
		req := &tacacs.AcctRequest{
			Flags: flags, Method: tacacs.AuthenMethodTacacs, PrivLvl: tacacs.PrivUser,
			Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin,
			User: "alice", Port: "tty0", RemAddr: "10.0.0.1",
			Args: []string{"task_id=7", "service=shell", "cmd=show version"},
		}
		_, body := cl.roundTrip(tacacs.TypeAcct, session, req.Encode())
		reply, err := tacacs.DecodeAcctReply(body)
		if err != nil {
			t.Fatalf("DecodeAcctReply: %v", err)
		}
		if reply.Status != tacacs.AcctStatusSuccess {
			t.Fatalf("flags %#x reply status = %d, want SUCCESS", flags, reply.Status)
		}
	}
}

func TestAccountingWireFlags(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sink := &captureSink[model.AcctEvent]{}
	writer := acct.NewWriter[model.AcctEvent](sink, "test", nil, log, 100, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go writer.Start(ctx)
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, testConfig(t)); err != nil {
		t.Fatal(err)
	}
	srv := New("", testKey, mgr, writer, log)
	// Use the octets from RFC 8907 table 2, independent of the encoder constants.
	const command = "show version"
	for _, tc := range []struct {
		flags tacacs.AcctFlags
		kind  string
	}{
		{0x00, ""}, {0x06, ""}, {0x0c, ""}, {0x0e, ""},
		{0x02, "start"}, {0x08, "update"}, {0x0a, "update"}, {0x04, "stop"},
	} {
		req := tacacs.AcctRequest{Flags: tc.flags, User: "alice", Args: []string{"cmd=" + command}}
		body, err := srv.handleAcct(tacacs.Header{}, req.Encode(), "192.0.2.1")
		if err != nil {
			t.Fatal(err)
		}
		reply, err := tacacs.DecodeAcctReply(body)
		if err != nil {
			t.Fatal(err)
		}
		status := tacacs.AcctStatusError
		if tc.kind != "" {
			status = tacacs.AcctStatusSuccess
		}
		if reply.Status != status {
			t.Fatalf("flags %#x: status %d, want %d", tc.flags, reply.Status, status)
		}
	}
	want := []struct{ kind, cmd string }{
		{"start", command}, {"update", ""}, {"update", command}, {"stop", command},
	}
	events := sink.wait(t, len(want))
	if len(events) != len(want) {
		t.Fatalf("recorded %d events, want %d", len(events), len(want))
	}
	for i, event := range events {
		var args []string
		if want[i].cmd != "" {
			args = []string{"cmd=" + want[i].cmd}
		}
		if event.Kind != want[i].kind || event.Cmd != want[i].cmd || !slices.Equal(event.Args, args) {
			t.Errorf("event %d: kind=%s, cmd=%q, args=%v", i, event.Kind, event.Cmd, event.Args)
		}
	}
}

// TestSingleConnectionMultiplexing runs two login sessions over one TCP
// connection the way single-connect devices do.
func TestSingleConnectionMultiplexing(t *testing.T) {
	cl := dial(t)

	s1 := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceLogin, User: "alice", Data: []byte("secret")}
	if r := cl.authen(500, s1.Encode()); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("session 500 status = %d, want PASS", r.Status)
	}

	s2 := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceLogin, User: "alice", Data: []byte("wrong")}
	if r := cl.authen(501, s2.Encode()); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("session 501 status = %d, want FAIL", r.Status)
	}
}

// TestSnapshotHotSwap verifies that reloading the snapshot changes answers
// on the fly, without restarting the listener.
func TestSnapshotHotSwap(t *testing.T) {
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, testConfig(t)); err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	srv := New("127.0.0.1:0", testKey, mgr, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() { _ = srv.Serve(ln) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	cl := &client{t: t, c: &tacacs.Conn{RW: conn, Key: []byte(testKey)}}

	pap := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceLogin, User: "mallory", Data: []byte("guess")}
	// mallory authenticates (identity concerns), but authorization
	// default-denies; a new snapshot with a policy for her flips the answer.
	if r := cl.authen(700, pap.Encode()); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("mallory authen = %d, want PASS", r.Status)
	}
	if r := cl.author(701, authorReq("mallory", "service=shell", "cmd=show clock")); r.Status != tacacs.AuthorStatusFail {
		t.Fatalf("mallory author before swap = %d, want FAIL", r.Status)
	}
	cfg2 := testConfig(t)
	cfg2.Policies = append(cfg2.Policies, model.Policy{
		Name: "guests", Priority: 30, Enabled: true, Allow: true,
		Match:   model.Match{Usernames: []string{"mallory"}},
		Outputs: model.Outputs{CmdAllow: []string{"show clock"}},
	})
	if err := mgr.Load(2, cfg2); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if r := cl.author(702, authorReq("mallory", "service=shell", "cmd=show clock")); r.Status != tacacs.AuthorStatusPassAdd {
		t.Fatalf("mallory author after swap = %d, want PASS_ADD", r.Status)
	}
	if r := cl.author(703, authorReq("mallory", "service=shell", "cmd=show version")); r.Status != tacacs.AuthorStatusFail {
		t.Fatalf("mallory other cmd after swap = %d, want FAIL", r.Status)
	}
}

// TestCleartextBodies ensures a client (mis)configured without the
// FlagUnencrypted bit still gets a usable answer: obfuscation is per-packet
// per RFC 8907, and the reply mirrors the request's flag.
func TestCleartextBodies(t *testing.T) {
	conn, err := net.Dial("tcp", startServer(t).String())
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	c := &tacacs.Conn{RW: conn, Key: nil} // no key: bodies stay cleartext
	start := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceLogin, User: "alice", Data: []byte("secret")}
	req := tacacs.Header{Major: tacacs.VersionMajor, Type: tacacs.TypeAuthen,
		SeqNo: 1, SessionID: 600, Flags: tacacs.FlagUnencrypted}
	if err := c.WritePacket(req, start.Encode()); err != nil {
		t.Fatalf("write: %v", err)
	}
	h, body, err := c.ReadPacket()
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if h.Flags&tacacs.FlagUnencrypted == 0 {
		t.Fatal("reply body obfuscated though request was cleartext")
	}
	reply, err := tacacs.DecodeAuthenReply(body)
	if err != nil {
		t.Fatalf("DecodeAuthenReply: %v", err)
	}
	if reply.Status != tacacs.AuthenStatusPass {
		t.Fatalf("status = %d, want PASS", reply.Status)
	}
}

func TestASCIIMFAFlow(t *testing.T) {
	cl := dial(t)
	const session = 800
	start := &tacacs.AuthenStart{
		Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin,
		User: "tina", Port: "tty0",
	}
	if r := cl.authen(session, start.Encode()); r.Status != tacacs.AuthenStatusGetPass {
		t.Fatalf("start = %d, want GETPASS", r.Status)
	}
	if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "tinapass"}).Encode()); r.Status != tacacs.AuthenStatusGetData {
		t.Fatalf("after password = %d, want GETDATA", r.Status)
	}

	code, _ := otp.Code(mfaSecret, time.Now().Unix())
	if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: code}).Encode()); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("correct TOTP = %d, want PASS", r.Status)
	}
}

func TestMFAWrongCodeRejected(t *testing.T) {
	cl := dial(t)
	const session = 801
	start := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin, User: "tina"}
	cl.authen(session, start.Encode())
	cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "tinapass"}).Encode())
	if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "000000"}).Encode()); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("bogus TOTP = %d, want FAIL", r.Status)
	}
}

func TestPAPRejectedForMFAUser(t *testing.T) {
	cl := dial(t)
	start := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin, User: "tina", Data: []byte("tinapass")}
	if r := cl.authen(802, start.Encode()); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("PAP for MFA user = %d, want FAIL", r.Status)
	}
}

// The authentication log says where an attempt came from: the line and the
// user's address the device reported with the login request. Both the
// single-packet methods and the multi-packet ASCII exchange carry them. A
// login that was granted also names the identity source that granted it.
func TestAuthLogRecordsSource(t *testing.T) {
	cases := []struct {
		name   string
		run    func(t *testing.T, cl *client)
		status tacacs.AuthenStatus
		want   model.AuthEvent
	}{
		{
			name: "PAP login",
			run: func(t *testing.T, cl *client) {
				start := &tacacs.AuthenStart{
					Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
					Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
					User: "alice", Port: "tty2", RemAddr: "192.0.2.10", Data: []byte("secret"),
				}
				if r := cl.authen(100, start.Encode()); r.Status != tacacs.AuthenStatusPass {
					t.Fatalf("status = %d, want PASS", r.Status)
				}
			},
			want: model.AuthEvent{Protocol: "tacacs", Username: "alice", Port: "tty2",
				RemAddr: "192.0.2.10", Method: "pap", Result: "success", Source: "local"},
		},
		{
			name: "ASCII login, wrong password",
			run: func(t *testing.T, cl *client) {
				const session = 200
				start := &tacacs.AuthenStart{
					Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
					Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin,
					Port: "vty0", RemAddr: "192.0.2.20",
				}
				if r := cl.authen(session, start.Encode()); r.Status != tacacs.AuthenStatusGetUser {
					t.Fatalf("start status = %d, want GETUSER", r.Status)
				}
				if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "bob"}).Encode()); r.Status != tacacs.AuthenStatusGetPass {
					t.Fatalf("after username status = %d, want GETPASS", r.Status)
				}
				if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "wrong"}).Encode()); r.Status != tacacs.AuthenStatusFail {
					t.Fatalf("after password status = %d, want FAIL", r.Status)
				}
			},
			want: model.AuthEvent{Protocol: "tacacs", Username: "bob", Port: "vty0",
				RemAddr: "192.0.2.20", Method: "ascii", Result: "invalid"},
		},
		{
			name: "enable mode",
			run: func(t *testing.T, cl *client) {
				start := &tacacs.AuthenStart{
					Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
					Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceEnable,
					User: "alice", Port: "tty3", RemAddr: "192.0.2.30", Data: []byte("secret"),
				}
				if r := cl.authen(900, start.Encode()); r.Status != tacacs.AuthenStatusPass {
					t.Fatalf("status = %d, want PASS", r.Status)
				}
			},
			want: model.AuthEvent{Protocol: "tacacs", Username: "alice", Port: "tty3",
				RemAddr: "192.0.2.30", Method: "enable", Result: "success", Reason: "user password", Source: "local"},
		},
		{
			// Interactive enable reaches the same checks: a user whose
			// policy denies device administration must not be able to
			// elevate with their login password.
			name: "interactive enable, no matching policy",
			run: func(t *testing.T, cl *client) {
				const session = 950
				start := &tacacs.AuthenStart{
					Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
					Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceEnable,
					User: "mallory", Port: "tty4", RemAddr: "192.0.2.40",
				}
				if r := cl.authen(session, start.Encode()); r.Status != tacacs.AuthenStatusGetPass {
					t.Fatalf("start status = %d, want GETPASS", r.Status)
				}
				if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "guess"}).Encode()); r.Status != tacacs.AuthenStatusFail {
					t.Fatalf("after password status = %d, want FAIL", r.Status)
				}
			},
			want: model.AuthEvent{Protocol: "tacacs", Username: "mallory", Port: "tty4",
				RemAddr: "192.0.2.40", Method: "enable", Result: "denied", Reason: "no matching policy"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl, sink := dialLogged(t)
			tc.run(t, cl)
			events := sink.wait(t, 1)
			if len(events) != 1 {
				t.Fatalf("logged %d events, want 1: %+v", len(events), events)
			}
			got := events[0]
			// The device address is the test connection's own, and the
			// platform's address it sent to is the listener's.
			if got.NASIP != "127.0.0.1" || got.Server != "127.0.0.1" {
				t.Errorf("nas_ip = %q server = %q, want the device's address and the listener's", got.NASIP, got.Server)
			}
			got.NASIP, got.Server, got.Time, got.Node = "", "", time.Time{}, ""
			if got != tc.want {
				t.Errorf("logged event = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Enable asked interactively (ASCII) takes the enable path too: the
// user's own password works when the profile has no enable secret, a wrong
// password fails, and the exchange is logged as enable with its line.
func TestEnableModeASCII(t *testing.T) {
	cases := []struct {
		name     string
		password string
		want     tacacs.AuthenStatus
	}{
		{"user password", "secret", tacacs.AuthenStatusPass},
		{"wrong password", "hunter2", tacacs.AuthenStatusFail},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := dial(t)
			const session = 950
			start := &tacacs.AuthenStart{
				Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
				Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceEnable,
				User: "alice", Port: "tty0",
			}
			if r := cl.authen(session, start.Encode()); r.Status != tacacs.AuthenStatusGetPass {
				t.Fatalf("start status = %d, want GETPASS", r.Status)
			}
			r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: tc.password}).Encode())
			if r.Status != tc.want {
				t.Fatalf("after password status = %d, want %d", r.Status, tc.want)
			}
		})
	}
}

// An enable exchange may also open without a username and ask for it first.
func TestEnableModeASCIIAsksUsername(t *testing.T) {
	cl := dial(t)
	const session = 951
	start := &tacacs.AuthenStart{
		Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
		Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceEnable,
		Port: "tty0",
	}
	if r := cl.authen(session, start.Encode()); r.Status != tacacs.AuthenStatusGetUser {
		t.Fatalf("start status = %d, want GETUSER", r.Status)
	}
	if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "alice"}).Encode()); r.Status != tacacs.AuthenStatusGetPass {
		t.Fatalf("after username status = %d, want GETPASS", r.Status)
	}
	if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: "secret"}).Encode()); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("after password status = %d, want PASS", r.Status)
	}
}

func TestEnableModeAuth(t *testing.T) {
	cl := dial(t)
	const session = 900
	// PAP enable: user alice types "enable", switch sends service=ENABLE.
	start := &tacacs.AuthenStart{
		Action:  tacacs.AuthenLogin,
		PrivLvl: tacacs.PrivUser,
		Type:    tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceEnable,
		User:    "alice",
		Port:    "tty0",
		Data:    []byte("secret"),
	}
	if r := cl.authen(session, start.Encode()); r.Status != tacacs.AuthenStatusPass {
		t.Fatalf("enable with user password = %d, want PASS", r.Status)
	}
}

func TestEnableModeWrongPassword(t *testing.T) {
	cl := dial(t)
	start := &tacacs.AuthenStart{
		Action:  tacacs.AuthenLogin,
		PrivLvl: tacacs.PrivUser,
		Type:    tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceEnable,
		User:    "alice",
		Data:    []byte("wrongenable"),
	}
	if r := cl.authen(901, start.Encode()); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("enable with wrong password = %d, want FAIL", r.Status)
	}
}

func TestEnableModeUnknownUser(t *testing.T) {
	cl := dial(t)
	start := &tacacs.AuthenStart{
		Action:  tacacs.AuthenLogin,
		PrivLvl: tacacs.PrivUser,
		Type:    tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceEnable,
		User:    "ghost",
		Data:    []byte("anything"),
	}
	if r := cl.authen(902, start.Encode()); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("enable for unknown user = %d, want FAIL", r.Status)
	}
}

func TestEnableModeNoPolicyMatch(t *testing.T) {
	cl := dial(t)
	// mallory has no matching policy → default deny
	start := &tacacs.AuthenStart{
		Action:  tacacs.AuthenLogin,
		PrivLvl: tacacs.PrivUser,
		Type:    tacacs.AuthenTypePAP,
		Service: tacacs.AuthenServiceEnable,
		User:    "mallory",
		Data:    []byte("guess"),
	}
	if r := cl.authen(903, start.Encode()); r.Status != tacacs.AuthenStatusFail {
		t.Fatalf("enable for no-policy user = %d, want FAIL", r.Status)
	}
}

// TestAuthenStatsCountOutcomes: the diagnostics counters must count login
// outcomes, not packets. An interactive (ASCII) login asks for the
// password before deciding; that prompt is a step, so a successful ASCII
// login is one pass and zero failures, and a rejected one is one failure.
func TestAuthenStatsCountOutcomes(t *testing.T) {
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, testConfig(t)); err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	srv := New("127.0.0.1:0", testKey, mgr, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })

	ascii := func(session uint32, user, password string) tacacs.AuthenStatus {
		cl := dialAt(t, ln.Addr())
		start := &tacacs.AuthenStart{
			Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
			Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin, Port: "tty0",
		}
		if r := cl.authen(session, start.Encode()); r.Status != tacacs.AuthenStatusGetUser {
			t.Fatalf("start status = %d, want GETUSER", r.Status)
		}
		if r := cl.authen(session, (&tacacs.AuthenContinue{UserMsg: user}).Encode()); r.Status != tacacs.AuthenStatusGetPass {
			t.Fatalf("after username status = %d, want GETPASS", r.Status)
		}
		return cl.authen(session, (&tacacs.AuthenContinue{UserMsg: password}).Encode()).Status
	}

	if got := ascii(301, "alice", "secret"); got != tacacs.AuthenStatusPass {
		t.Fatalf("valid login = %d, want PASS", got)
	}
	if got := ascii(302, "alice", "wrong"); got != tacacs.AuthenStatusFail {
		t.Fatalf("invalid login = %d, want FAIL", got)
	}
	if pass, fail := srv.Stats.AuthenPass.Load(), srv.Stats.AuthenFail.Load(); pass != 1 || fail != 1 {
		t.Errorf("after one good and one bad interactive login: pass=%d fail=%d, want 1/1 (prompts are not failures)", pass, fail)
	}
}

// TestUserZoneAuthorization: a policy limited to a time range set to the
// user's zone evaluates it in that zone — taken from the user's own record
// or, failing that, from a user group — and refuses the users without a
// zone or outside the window in their own zone.
func TestUserZoneAuthorization(t *testing.T) {
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	// A two-hour window around the Shanghai clock: the test runs inside it
	// there and (eight hours off) outside it in UTC.
	now := time.Now().In(shanghai)
	priv1 := 1
	cfg := testConfig(t)
	cfg.Users = append(cfg.Users,
		model.User{Username: "zown", Groups: []string{"timed"}, Hash: fastHash(t, "pw"), TZ: "Asia/Shanghai"},
		model.User{Username: "zgrp", Groups: []string{"timed", "tz-sh"}, Hash: fastHash(t, "pw")},
		model.User{Username: "zutc", Groups: []string{"timed"}, Hash: fastHash(t, "pw"), TZ: "UTC"},
		model.User{Username: "znone", Groups: []string{"timed"}, Hash: fastHash(t, "pw")},
	)
	cfg.UserGroups = []model.UserGroup{{Name: "tz-sh", TZ: "Asia/Shanghai"}}
	cfg.Policies = append(cfg.Policies, model.Policy{
		Name: "timed", Priority: 5, Enabled: true, Allow: true,
		Match: model.Match{UserGroups: []string{"timed"}, Protocol: "tacacs", Time: &model.TimeWindow{
			Start: now.Add(-time.Hour).Format("15:04"), End: now.Add(time.Hour).Format("15:04"),
			TZ: model.TimeZoneUser,
		}},
		Outputs: model.Outputs{PrivLvl: &priv1},
	})
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	srv := New("127.0.0.1:0", testKey, mgr, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })

	for _, tc := range []struct {
		user string
		want bool
		why  string
	}{
		{"zown", true, "inside the window in the user's own zone"},
		{"zgrp", true, "inside the window in the zone inherited from a user group"},
		{"zutc", false, "outside the window in the user's own zone"},
		{"znone", false, "no zone on the user or their groups"},
	} {
		cl := dialAt(t, ln.Addr())
		start := &tacacs.AuthenStart{
			Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
			Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin, Port: "tty0",
		}
		if r := cl.authen(400, start.Encode()); r.Status != tacacs.AuthenStatusGetUser {
			t.Fatalf("%s: start status = %d", tc.user, r.Status)
		}
		cl.authen(400, (&tacacs.AuthenContinue{UserMsg: tc.user}).Encode())
		if r := cl.authen(400, (&tacacs.AuthenContinue{UserMsg: "pw"}).Encode()); r.Status != tacacs.AuthenStatusPass {
			t.Fatalf("%s: login = %d", tc.user, r.Status)
		}
		resp := cl.author(401, authorReq(tc.user, "service=shell"))
		if got := resp.Status == tacacs.AuthorStatusPassAdd || resp.Status == tacacs.AuthorStatusPassRepl; got != tc.want {
			t.Errorf("%s: authorized = %v (%s), want %v (status %d)", tc.user, got, tc.why, tc.want, resp.Status)
		}
	}
}

// TestRuleLogicAuthorization: the rules are numbered and the logic says
// how they combine. "1 or (2 and 3)" grants zoe from anywhere, or the
// night-ops group from the management host, and nobody else.
func TestRuleLogicAuthorization(t *testing.T) {
	priv1 := 1
	cfg := testConfig(t)
	cfg.Users = append(cfg.Users,
		model.User{Username: "zoe", Hash: fastHash(t, "pw")},
		model.User{Username: "yan", Groups: []string{"night-ops"}, Hash: fastHash(t, "pw")},
		model.User{Username: "mallory2", Groups: []string{"others"}, Hash: fastHash(t, "pw")},
	)
	cfg.Policies = append(cfg.Policies, model.Policy{
		Name: "zoe-or-night-ops", Priority: 5, Enabled: true, Allow: true,
		Match: model.Match{
			Logic: "1 or (2 and 3)",
			Rules: []model.Condition{
				{Field: "usernames", Values: []string{"zoe"}},
				{Field: "user_groups", Values: []string{"night-ops"}},
				{Field: "device_ips", Values: []string{"127.0.0.1"}},
			},
		},
		Outputs: model.Outputs{PrivLvl: &priv1},
	})
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatalf("load snapshot: %v", err)
	}
	srv := New("127.0.0.1:0", testKey, mgr, nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })

	for _, tc := range []struct {
		user string
		want bool
		why  string
	}{
		{"zoe", true, "rule 1 on its own"},
		{"yan", true, "night-ops from the management host: rules 2 and 3"},
		{"mallory2", false, "in no rule"},
	} {
		cl := dialAt(t, ln.Addr())
		start := &tacacs.AuthenStart{
			Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
			Type: tacacs.AuthenTypeASCII, Service: tacacs.AuthenServiceLogin, Port: "tty0",
		}
		cl.authen(500, start.Encode())
		cl.authen(500, (&tacacs.AuthenContinue{UserMsg: tc.user}).Encode())
		if r := cl.authen(500, (&tacacs.AuthenContinue{UserMsg: "pw"}).Encode()); r.Status != tacacs.AuthenStatusPass {
			t.Fatalf("%s: login = %d", tc.user, r.Status)
		}
		resp := cl.author(501, authorReq(tc.user, "service=shell"))
		if got := resp.Status == tacacs.AuthorStatusPassAdd || resp.Status == tacacs.AuthorStatusPassRepl; got != tc.want {
			t.Errorf("%s (%s): authorized = %v, want %v (status %d)", tc.user, tc.why, got, tc.want, resp.Status)
		}
	}
}

// TestKeysFor: which key a connection is opened with — the device's own,
// else those of its range — and when it is not opened at all. A device
// without any is served with the daemon-wide key only where there is one:
// the standalone engine's -key, kept for installations that began with
// it. A site node has none (RequireKey): there such a device is refused,
// and so is one that was never entered.
func TestKeysFor(t *testing.T) {
	cfg := model.Config{Devices: []model.Device{
		{Name: "sw1", IP: "10.0.0.1", TacacsKey: "device-key"},
		{Name: "sw2", IP: "10.0.0.2"}, // no key of its own
		{Name: "radius-only", IP: "192.0.2.4", AuthProtocols: []string{"radius"}, RadiusSecret: "r", TacacsKey: "saved"},
		{Name: "net", IP: "192.0.2.0/24", TacacsKey: "network-key"},
	}}
	snap := func(site bool) *snapshot.Manager {
		mgr := &snapshot.Manager{}
		c := cfg
		if site {
			c.Site = &model.SiteSettings{}
		}
		if err := mgr.Load(1, c); err != nil {
			t.Fatal(err)
		}
		return mgr
	}
	cases := []struct {
		name       string
		require    bool
		daemon     bool // whether the engine was given a daemon-wide key
		site       bool // whether this is a site node
		remote     string
		wantKey    string
		wantSource string
		wantKeyed  bool
	}{
		{"explicitly disabled excludes device, network and daemon keys", false, true, false, "192.0.2.4", "", "device", false},
		{"the device's own key comes first", true, true, true, "10.0.0.1", "device-key", "device", true},
		{"then the daemon-wide one, on a site node too", true, true, true, "10.0.0.9", "daemon-key", "daemon-wide", true},
		{"and on a standalone engine", false, true, false, "10.0.0.9", "daemon-key", "daemon-wide", true},
		{"a device entered without a key, on a site node with none: refused", true, false, true, "10.0.0.2", "", "device", false},
		{"an address never entered, on a node with no key: refused", true, false, true, "10.0.0.9", "", "device", false},
		{"not a site node: an empty key is the operator's choice", false, false, false, "10.0.0.9", "", "device", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := &Server{Key: []byte(boolKey(tc.daemon)), Snap: snap(tc.site), RequireKey: tc.require}
			keys, source, _, _, keyed := srv.keysFor(tc.remote)
			if string(keys.Key) != tc.wantKey || keyed != tc.wantKeyed || source != tc.wantSource {
				t.Errorf("key = %q from %q, served = %v; want %q from %q, %v",
					keys.Key, source, keyed, tc.wantKey, tc.wantSource, tc.wantKeyed)
			}
		})
	}
}

// TestPreviousKeyEnds: the key before the current one is accepted until
// the moment set for it to end, and not after; with no moment set, until
// the platform ends it.
func TestPreviousKeyEnds(t *testing.T) {
	device := model.Device{Name: "sw1", IP: "10.0.0.1", TacacsKey: "new-key",
		TacacsKeyInfo: &model.KeyInfo{Rotation: &model.KeyRotation{Previous: "old-key"}}}
	open := func(until time.Time) snapshot.DeviceKeys {
		device.TacacsKeyInfo.Rotation.PreviousUntil = until
		mgr := &snapshot.Manager{}
		if err := mgr.Load(1, model.Config{Devices: []model.Device{device}}); err != nil {
			t.Fatal(err)
		}
		keys, _, _, _, _ := (&Server{Snap: mgr}).keysFor("10.0.0.1")
		return keys
	}
	if keys := open(time.Time{}); string(keys.Previous) != "old-key" {
		t.Errorf("with no end set, the previous key = %q, want it kept", keys.Previous)
	}
	if keys := open(time.Now().Add(time.Hour)); string(keys.Previous) != "old-key" {
		t.Errorf("before the end, the previous key = %q, want it kept", keys.Previous)
	}
	if keys := open(time.Now().Add(-time.Hour)); len(keys.Previous) != 0 {
		t.Errorf("after the end, the previous key = %q, want it gone", keys.Previous)
	}
}

// boolKey is "daemon-key" for true: the engine's -key in a test.
func boolKey(on bool) string {
	if on {
		return "daemon-key"
	}
	return ""
}

// TestUnverifiableIsNotTheUsersFailure: with the directory unreachable, a
// user who keeps trying is not locked out — nothing checked their
// password, so nothing failed. A wrong password that a reachable source
// does refuse is counted as before.
func TestUnverifiableIsNotTheUsersFailure(t *testing.T) {
	mgr := &snapshot.Manager{}
	cfg := testConfig(t)
	// A directory that cannot be asked (nothing listens there), ahead of
	// the local store in the chain.
	cfg.IdentitySources = []model.IdentitySource{{Name: "dead", Type: "ldap", URL: "ldap://127.0.0.1:1", BaseDN: "dc=x"}}
	cfg.IdentitySequences = []model.IdentitySequence{{Name: "default", Sources: []string{"dead"}}}
	cfg.IdentityDefault = "default"
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	sink := &captureSink[model.AuthEvent]{}
	log := acct.NewWriter[model.AuthEvent](sink, "test", nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)), 100, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	go log.Start(ctx)
	t.Cleanup(cancel)
	srv := New("127.0.0.1:0", testKey, mgr, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.AuthLog = log
	// The lockout a node without Redis keeps in memory.
	srv.Limiter = ratelimit.NewMemory(ratelimit.Default)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })

	attempt := func(user, password string) tacacs.AuthenStatus {
		cl := dialAt(t, ln.Addr())
		start := &tacacs.AuthenStart{
			Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
			Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
			User: user, Port: "tty0", Data: []byte(password),
		}
		return cl.authen(100, start.Encode()).Status
	}
	results := func(user string) (out []string) {
		sink.mu.Lock()
		defer sink.mu.Unlock()
		for _, e := range sink.events {
			if e.Username == user {
				out = append(out, e.Result)
			}
		}
		return out
	}
	// alice is a local user; the directory that comes first cannot be
	// asked. Nobody's password is checked for a user no source answered
	// about.
	for i := 0; i < 8; i++ {
		if st := attempt("ghost", "whatever"); st != tacacs.AuthenStatusFail {
			t.Fatalf("attempt %d: status = %d, want FAIL", i+1, st)
		}
	}
	sink.wait(t, 8) // the log is written in batches, in its own time
	if got := results("ghost"); len(got) != 8 || slices.Contains(got, "locked") || got[0] != "error" {
		t.Errorf("a user no source could be asked about: %v, want eight `error` and no lockout", got)
	}
	// A password a reachable source refuses is the user's failure.
	for i := 0; i < 8; i++ {
		attempt("alice", "wrong")
	}
	sink.wait(t, 16)
	if got := results("alice"); len(got) != 8 || got[len(got)-1] != "locked" {
		t.Errorf("a refused password: %v, want the lockout to come", got)
	}
}

// TestNXOSRole: an NX-OS session comes in as network-operator, every EXEC
// command going through the command set; a profile asking for it — the
// platform's own key-rotation account — has it come in as network-admin,
// the only role NX-OS lets configure anything. Whatever the profile's
// privilege level: on NX-OS the role is what counts.
func TestNXOSRole(t *testing.T) {
	operator := []string{"priv-lvl=5", `cisco-av-pair=shell:roles="network-operator"`}
	admin := []string{"priv-lvl=15", `cisco-av-pair=shell:roles="network-admin"`}
	for _, vendor := range []string{"cisco-nxos", "nxos"} {
		for name, tc := range map[string]struct {
			args []string
			want []string
		}{
			"as a rule": {nil, operator},
			"asked for by a profile, its other pairs kept": {[]string{"idletime=10", "nxos-role=network-admin"}, append(slices.Clone(admin), "idletime=10")},
			"asked for something else":                     {[]string{"nxos-role=vlan-network"}, operator},
		} {
			if got := tacacs.ShellArgs(vendor, 15, tc.args); !slices.Equal(got, tc.want) {
				t.Errorf("%s, %s = %q, want %q", vendor, name, got, tc.want)
			}
		}
	}
	// Elsewhere the level is the profile's, and the extra pairs travel.
	if got := tacacs.ShellArgs("cisco", 15, []string{"nxos-role=network-admin"}); !slices.Equal(got, []string{"priv-lvl=15"}) {
		t.Errorf("a Cisco IOS session = %q: the NX-OS word must not reach the device", got)
	}
}

// TestOldConnectionIsNotTheNewKey: once a device's key is changed on the
// platform, a connection it opened before — with the key that is now the
// previous one — goes on working, and its events say it sends with the
// previous key. Only a connection opened with the new key counts as the
// device having been given it: that is what the management node waits for
// before dropping the old one.
func TestOldConnectionIsNotTheNewKey(t *testing.T) {
	sink := &captureSink[model.AuthEvent]{}
	log := acct.NewWriter[model.AuthEvent](sink, "test", nil,
		slog.New(slog.NewTextHandler(io.Discard, nil)), 100, 1, time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	go log.Start(ctx)
	t.Cleanup(cancel)

	mgr := &snapshot.Manager{}
	cfg := testConfig(t)
	cfg.Devices = []model.Device{{Name: "sw", IP: "127.0.0.1/32", TacacsKey: testKey}}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	srv := New("127.0.0.1:0", "", mgr, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.AuthLog = log
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { ln.Close() })
	login := func(cl *client) {
		t.Helper()
		start := &tacacs.AuthenStart{
			Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser,
			Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin,
			User: "alice", Port: "tty2", Data: []byte("secret"),
		}
		if r := cl.authen(100, start.Encode()); r.Status != tacacs.AuthenStatusPass {
			t.Fatalf("status = %d, want PASS", r.Status)
		}
	}

	// A device on its key, then the key changed on the platform with the
	// old one kept beside the new one. Encrypted, as devices are.
	encrypted := func(cl *client) *client {
		cl.plain = false
		return cl
	}
	old := encrypted(dialAt(t, ln.Addr()))
	login(old)
	dev := cfg.Devices[0]
	dev.TacacsKey, dev.TacacsKeyInfo = "new-key", &model.KeyInfo{SetAt: time.Now(), Rotation: &model.KeyRotation{Previous: testKey}}
	cfg.Devices[0] = dev
	if err := mgr.Load(2, cfg); err != nil {
		t.Fatal(err)
	}
	login(old)                                           // the connection from before, still open
	login(encrypted(dialKeyed(t, ln.Addr(), "new-key"))) // one opened with the new key
	login(encrypted(dialKeyed(t, ln.Addr(), testKey)))   // one opened with the old, still accepted

	events := sink.wait(t, 4)
	// The connection from before, one with the new key, then one opened
	// with the old key — accepted beside the new one while the change is
	// under way, and saying so.
	want := []string{"", "previous", "", "previous"}
	if len(events) != len(want) {
		t.Fatalf("%d events recorded: %+v", len(events), events)
	}
	for i, e := range events {
		if e.KeyUsed != want[i] {
			t.Errorf("login %d recorded as sent with key %q, want %q", i+1, e.KeyUsed, want[i])
		}
	}
}

func TestTACACSAuthorizationRequiresAvailableAccount(t *testing.T) {
	cfg := testConfig(t)
	now := time.Now()
	cfg.Users = append(cfg.Users, model.User{Username: "disabled", Disabled: true}, model.User{Username: "expired", ExpiresAt: &now})
	cfg.Policies = []model.Policy{{Name: "equipment", Enabled: true, Allow: true, Match: model.Match{Protocol: "tacacs"}}}
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	srv := New("", testKey, mgr, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, tc := range []struct {
		user   string
		status tacacs.AuthorStatus
	}{
		{"alice", tacacs.AuthorStatusPassAdd}, {"unregistered", tacacs.AuthorStatusFail},
		{"disabled", tacacs.AuthorStatusFail}, {"expired", tacacs.AuthorStatusFail},
	} {
		for _, cmd := range []string{"cmd=", "cmd=show"} {
			t.Run(tc.user+"/"+cmd, func(t *testing.T) {
				body, err := srv.handleAuthor(tacacs.Header{}, authorReq(tc.user, "service=shell", cmd).Encode(), "127.0.0.1")
				if err != nil {
					t.Fatal(err)
				}
				reply, err := tacacs.DecodeAuthorResponse(body)
				if err != nil {
					t.Fatal(err)
				}
				if reply.Status != tc.status {
					t.Errorf("status = %d, want %d", reply.Status, tc.status)
				}
			})
		}
	}
}

func TestCiscoShellProfileLevelZero(t *testing.T) {
	cfg := testConfig(t)
	zero := 0
	cfg.Devices = []model.Device{{IP: "127.0.0.1", Name: "ios", Vendor: "cisco"}}
	cfg.TacacsProfiles = []model.TacacsProfile{{Name: "level-zero", PrivLvl: &zero}}
	cfg.Policies[0].Outputs = model.Outputs{TacacsProfileRef: "level-zero"}
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	srv := New("", testKey, mgr, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	body, err := srv.handleAuthor(tacacs.Header{}, authorReq("alice", "service=shell", "cmd=").Encode(), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	reply, err := tacacs.DecodeAuthorResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Status != tacacs.AuthorStatusPassAdd || !slices.Equal(reply.Args, []string{"priv-lvl=0"}) {
		t.Fatalf("unexpected shell grant: %+v", reply)
	}
}

func TestFortiGateAuthorization(t *testing.T) {
	for _, tc := range []struct {
		name, vendor, service, profile string
		restricted, allow              bool
	}{
		{"full", "fortinet", "fortigate", "super_admin", false, true},
		{"readonly", "fortigate", "fortigate", "super_admin_readonly", false, true},
		{"custom profile", "fortinet", "fortigate", "noc_readonly", false, true},
		{"numeric level alone", "fortinet", "fortigate", "", false, false},
		{"command restrictions", "fortinet", "fortigate", "super_admin", true, false},
		{"wrong service", "fortinet", "shell", "super_admin", false, false},
		{"wrong vendor", "cisco", "fortigate", "super_admin", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			cfg.Devices = []model.Device{{IP: "127.0.0.1", Name: "gate", Vendor: tc.vendor}}
			cfg.Policies[0].Outputs.CmdDeny = nil
			if tc.restricted {
				cfg.Policies[0].Outputs.CmdDeny = []string{"delete.*"}
			}
			if tc.profile != "" {
				cfg.Policies[0].Outputs.Args = []string{"admin_prof=" + tc.profile, "memberof=Network"}
			}
			mgr := &snapshot.Manager{}
			if err := mgr.Load(1, cfg); err != nil {
				t.Fatal(err)
			}
			srv := New("", testKey, mgr, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
			body, err := srv.handleAuthor(tacacs.Header{}, authorReq("alice", "service="+tc.service, "admin_prof*super_admin").Encode(), "127.0.0.1")
			if err != nil {
				t.Fatal(err)
			}
			reply, err := tacacs.DecodeAuthorResponse(body)
			if err != nil {
				t.Fatal(err)
			}
			if tc.allow {
				if reply.Status != tacacs.AuthorStatusPassRepl || !slices.Equal(reply.Args, []string{"service=fortigate", "admin_prof=" + tc.profile, "memberof=Network"}) {
					t.Fatal(reply)
				}
			} else if reply.Status != tacacs.AuthorStatusFail {
				t.Fatal(reply)
			}
		})
	}
}

func TestTACACSProtocolMFAOverride(t *testing.T) {
	cfg := testConfig(t)
	cfg.MFAProtocols = model.MFAProtocols{"radius": model.MFAOff, "tacacs": model.MFARequired}
	cfg.Policies[0].Outputs.MFA = model.MFAOff
	cfg.Users[3].Hash = fastHash(t, "literal654321")
	cl := dialAt(t, startServerWithConfig(t, nil, cfg))
	for i, tc := range []struct {
		user, password string
		status         tacacs.AuthenStatus
	}{
		{"tina", "literal654321", tacacs.AuthenStatusPass},
		{"tina", "wrong", tacacs.AuthenStatusFail},
		{"bob", "readerpass", tacacs.AuthenStatusFail},
	} {
		start := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, PrivLvl: tacacs.PrivUser, Type: tacacs.AuthenTypePAP, Service: tacacs.AuthenServiceLogin, User: tc.user, Data: []byte(tc.password)}
		if r := cl.authen(uint32(900+i), start.Encode()); r.Status != tc.status {
			t.Fatalf("%s: status %d, want %d", tc.user, r.Status, tc.status)
		}
	}
}

func TestCombinedTACACSLogin(t *testing.T) {
	for _, method := range []tacacs.AuthenType{tacacs.AuthenTypePAP, tacacs.AuthenTypeASCII} {
		cfg := testConfig(t)
		cfg.Users[1].Hash = fastHash(t, "literal123456")
		cfg.Users[3].Hash = fastHash(t, "bound123456")
		cfg.Policies[0].Outputs.MFA = model.MFARequired
		cl := dialAt(t, startServerWithConfig(t, nil, cfg))
		cl.plain = false
		code, err := otp.Code(mfaSecret, time.Now().Unix())
		if err != nil {
			t.Fatal(err)
		}
		wrong := "000000"
		for n := 1; otp.Verify(mfaSecret, wrong, time.Now()); n++ {
			wrong = fmt.Sprintf("%06d", n)
		}
		for i, tc := range []struct {
			user, input string
			ok          bool
		}{
			{"tina", "bound123456" + code, true}, {"tina", "bound123456" + wrong, false},
			{"tina", "wrong" + code, false}, {"tina", code, false}, {"alice", "secret" + code, false},
			{"bob", "literal123456", true}, {"bob", "literal123456" + code, false},
		} {
			id := uint32(1600 + i)
			start := &tacacs.AuthenStart{Action: tacacs.AuthenLogin, Type: method, Service: tacacs.AuthenServiceLogin, User: tc.user}
			var reply *tacacs.AuthenReply
			if method == tacacs.AuthenTypePAP {
				start.Data = []byte(tc.input)
				reply = cl.authen(id, start.Encode())
			} else {
				if cl.authen(id, start.Encode()).Status != tacacs.AuthenStatusGetPass {
					t.Fatal("missing password prompt")
				}
				reply = cl.authen(id, (&tacacs.AuthenContinue{UserMsg: tc.input}).Encode())
			}
			expected := tacacs.AuthenStatusFail
			if tc.ok {
				expected = tacacs.AuthenStatusPass
			}
			if reply.Status != expected {
				t.Errorf("method %v case %d: got %v, want %v", method, i, reply.Status, expected)
			}
		}
	}
}
