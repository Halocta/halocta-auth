// Package server implements the tacacsd daemon: TACACS+ (RFC 8907) wire
// handling plus the authentication pipeline hooks (identity provider,
// policy engine, accounting writer) from docs/design.md section 4.
package server

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"halocta/internal/acct"
	"halocta/internal/model"
	"halocta/internal/otp"
	"halocta/internal/policy"
	"halocta/internal/ratelimit"
	"halocta/internal/session"
	"halocta/internal/snapshot"
	"halocta/internal/tacacs"
)

// Server serves TACACS+ on one TCP listener.
type Server struct {
	Addr string
	Key  []byte
	// RequireKey refuses a connection for which no key is configured at
	// all, instead of serving it unencrypted. A site node sets it: its
	// keys come with the snapshot, and it has no daemon-wide one.
	RequireKey bool
	// lastConn remembers, by device address, what its last connection
	// said: which key it was opened with, and which of the platform's
	// addresses it came to. Its authentication events say the same, which
	// is how the management node tells which devices have not been given a
	// new key yet, and which of its addresses a device is configured with.
	lastConn sync.Map // remote address → connNote
	Snap     *snapshot.Manager
	// StartedAt is when this process began to serve. Its diagnostics say
	// so, and the node agent reports it.
	StartedAt time.Time
	// Node is the node this daemon serves, as the management node named
	// it. Its diagnostics say so, and the node agent believes a
	// diagnostics endpoint only when it answers with this name: another
	// daemon's endpoint may sit on the same port.
	Node string
	// Diagnostics counters (atomic, read via /debug).
	Stats ServerStats
	Acct  *acct.Writer[model.AcctEvent] // nil drops accounting events
	// Limiter gates repeated failed logins (docs/design.md section 8.2);
	// nil disables lockout.
	Limiter ratelimit.Limiter
	// Sessions registers online sessions from accounting records
	// (docs/design.md section 7.1); nil disables.
	Sessions session.Registry
	// AuthzLog records authorization decisions (exec grant + per-command
	// permit/deny) for the authorization logs; nil drops them.
	AuthzLog *acct.Writer[model.AuthzEvent]
	// AuthLog records authentication attempt outcomes (success and
	// failure); nil disables.
	AuthLog *acct.Writer[model.AuthEvent]
	Log     *slog.Logger

	listener net.Listener
}

// locked reports whether the principal is currently locked out.
func (s *Server) locked(username string) bool {
	return s.Limiter != nil && s.Limiter.Locked(context.Background(), username)
}

// noteFailure records one failed credential check.
func (s *Server) noteFailure(username string) {
	if s.Limiter != nil {
		s.Limiter.RecordFailure(context.Background(), username)
	}
}

// logAuthz records one authorization decision (best-effort, async batch).
// detail carries what an exec permit granted, as the attribute pairs sent
// back to the device.
func (s *Server) logAuthz(remote, username, device string, req *tacacs.AuthorRequest, h tacacs.Header,
	kind, cmd, result, reason, policyName, detail string) {
	if s.AuthzLog == nil {
		return
	}
	ev := model.AuthzEvent{
		Time: time.Now(), Protocol: "tacacs", Username: username, NASIP: remote,
		Device: device, Kind: kind, Cmd: cmd, Result: result,
		Reason: reason, Policy: policyName, Detail: detail,
	}
	if req != nil {
		ev.Port, ev.RemAddr = req.Port, req.RemAddr
	}
	_ = h
	s.AuthzLog.Record(ev)
}

// logAuth records one authentication outcome with where the attempt came
// from: the device address, and the line and the user's address as the
// device reported them. Always non-blocking.
func (s *Server) logAuth(nas, port, rem, username, method, result, reason string) {
	s.logAuthBy("", nas, port, rem, username, method, result, reason)
}

// logAuthBy is logAuth for an attempt an identity source decided. The
// event names the source, so that the log shows which source let a user
// in — and so that a switch to a backup source can be seen.
func (s *Server) logAuthBy(source, nas, port, rem, username, method, result, reason string) {
	if s.AuthLog == nil {
		return
	}
	n := s.lastConnOf(nas)
	s.AuthLog.Record(model.AuthEvent{
		Time: time.Now(), Protocol: "tacacs", Username: username,
		NASIP: nas, Port: port, RemAddr: rem,
		Method: method, Result: result, Reason: reason, Source: source,
		KeyUsed: n.keyUsed(s.currentKey(nas)), Server: n.server,
	})
}

// connNote is what a device's last connection said.
type connNote struct {
	// key is the one the connection was opened with.
	key []byte
	// server is the platform's address the device sent to.
	server string
}

// keyUsed says, for the connection's events, whether it sends with the
// device's current key. It is judged against the key the device has at
// the moment, not against what the connection began with: one opened
// before a change of key goes on being the old key's after it, and must
// not pass for the new one's.
func (n connNote) keyUsed(current []byte) string {
	if bytes.Equal(n.key, current) {
		return ""
	}
	return "previous"
}

// currentKey is the key the device has now.
func (s *Server) currentKey(remote string) []byte {
	keys, _, _, _, _ := s.keysFor(remote)
	return keys.Key
}

// noteConn remembers what a device's connection said: the key it was
// opened with, and which of the platform's addresses it came to. A device
// sending with anything but its current key is said out loud, once.
func (s *Server) noteConn(remote string, n connNote) {
	current := s.currentKey(remote)
	last, had := s.lastConn.Load(remote)
	if had {
		if was := last.(connNote); bytes.Equal(was.key, n.key) && was.server == n.server {
			return
		}
	}
	s.lastConn.Store(remote, n)
	wasStale := had && last.(connNote).keyUsed(current) == "previous"
	if n.keyUsed(current) == "previous" && !wasStale {
		s.Log.Warn("device sends with a key that is not its current one: it has not been given the new key",
			"remote", remote)
	}
}

// lastConnOf is what the device's last connection said; nothing, when it
// has had none.
func (s *Server) lastConnOf(remote string) connNote {
	if last, ok := s.lastConn.Load(remote); ok {
		return last.(connNote)
	}
	return connNote{}
}

// New builds a server. key is the shared obfuscation key; empty means
// cleartext bodies (development only).
func New(addr, key string, snap *snapshot.Manager, aw *acct.Writer[model.AcctEvent], log *slog.Logger) *Server {
	return &Server{Addr: addr, Key: []byte(key), Snap: snap, Acct: aw, Log: log, StartedAt: time.Now()}
}

// SetSessions wires the online-session registry (optional). Recording is
// best-effort and never blocks the authentication path.
func (s *Server) SetSessions(r session.Registry) { s.Sessions = r }

// sessionStopByUser clears every online TACACS+ session of one user on
// one NAS (Cisco exec-stop session_id mismatch fallback).
func (s *Server) sessionStopByUser(user, nas string) {
	go func() {
		ctx := context.Background()
		entries, err := s.Sessions.List(ctx)
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.Protocol == "tacacs" && e.Username == user && e.NAS == nas {
				s.Sessions.Stop(ctx, e.Protocol, e.ID)
			}
		}
	}()
}

// sessionStart records a login as online.
func (s *Server) sessionStart(id uint32, user, nas, port string) {
	if s.Sessions == nil {
		return
	}
	go s.Sessions.Start(context.Background(), session.Entry{
		Protocol: "tacacs", ID: fmt.Sprint(id), Username: user, NAS: nas, Port: port,
	})
}

// sessionStop clears a session once its accounting closes.
func (s *Server) sessionStop(id uint32) {
	if s.Sessions == nil {
		return
	}
	go s.Sessions.Stop(context.Background(), "tacacs", fmt.Sprint(id))
}

// ListenAndServe accepts connections until the listener fails.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	return s.Serve(ln)
}

// Serve accepts connections on an already-bound listener (used by tests).
func (s *Server) Serve(ln net.Listener) error {
	s.listener = ln
	s.Log.Info("tacacsd listening", "addr", ln.Addr().String())
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.serveConn(conn)
	}
}

// ServerStats tracks TACACS+ daemon diagnostics.
type ServerStats struct {
	ActiveConns atomic.Int64
	TotalConns  atomic.Int64
	AuthenTotal atomic.Int64
	AuthenPass  atomic.Int64
	AuthenFail  atomic.Int64
	AuthorTotal atomic.Int64
	AuthorPass  atomic.Int64
	AuthorFail  atomic.Int64
	AcctTotal   atomic.Int64
	// UnkeyedConns counts connections refused for want of a key.
	UnkeyedConns atomic.Int64
}

// StatsSnapshot returns a point-in-time copy for the diagnostics endpoint:
// the counters, when the daemon started, and how each identity source is
// doing — which the node agent relays to the management node.
func (s *Server) StatsSnapshot() map[string]any {
	out := map[string]any{
		"service":             "tacacs",
		"mfa_version":         s.Snap.Get().Version,
		"node":                s.Node,
		"started_at":          s.StartedAt.UTC().Format(time.RFC3339),
		"active_connections":  s.Stats.ActiveConns.Load(),
		"total_connections":   s.Stats.TotalConns.Load(),
		"authen_total":        s.Stats.AuthenTotal.Load(),
		"authen_pass":         s.Stats.AuthenPass.Load(),
		"authen_fail":         s.Stats.AuthenFail.Load(),
		"author_total":        s.Stats.AuthorTotal.Load(),
		"author_pass":         s.Stats.AuthorPass.Load(),
		"author_fail":         s.Stats.AuthorFail.Load(),
		"acct_total":          s.Stats.AcctTotal.Load(),
		"unkeyed_connections": s.Stats.UnkeyedConns.Load(),
	}
	if health := s.Snap.Get().Directory.Health(); len(health) > 0 {
		out["identity_sources"] = health
	}
	return out
}

// loginSession tracks one ASCII login exchange on a connection.
type loginSession struct {
	user  string
	phase int // 0 = username, 1 = password, 2 = TOTP code
	// enable marks a service=ENABLE exchange: its password must go through
	// the enable checks (policy match, profile enable secret), not the
	// plain login comparison.
	enable bool
	// port and rem are the line and the user's address as the device
	// reported them in the START packet; the outcome is logged with them.
	port, rem string
	// mfaSecret carries the verified account’s TOTP secret between password and code
	// phases; it never leaves this connection's memory.
	mfaSecret  string
	mfaSource  string
	mfaVersion int64
	mfaExpires *time.Time
}

// keysFor is how a connection from remote is opened, and whether it may
// be opened at all. The keys are the device's own — or those of the range
// it is in, the most specific entry that has a key (docs/design.md section
// 3.3) — and, while the device is being moved to a new key, the one before
// it: until the moment set for it to end, if one was.
//
// A device without any is served with the daemon-wide key only where there
// is one: the standalone engine's -key, a key shared by every such device,
// kept for installations that began with it. A site node has none
// (RequireKey): there a device without a key is refused, and so is one
// that was never entered.
func (s *Server) keysFor(remote string) (keys snapshot.DeviceKeys, source, device string, found, keyed bool) {
	keys, device, found = s.Snap.Get().DeviceKeys(remote)
	source = "device"
	if keys.Blocked {
		return keys, source, device, found, false
	}
	if !keys.PreviousUntil.IsZero() && time.Now().After(keys.PreviousUntil) {
		keys.Previous = nil
	}
	if len(keys.Key) == 0 && len(s.Key) > 0 {
		keys.Key, source = s.Key, "daemon-wide"
	}
	return keys, source, device, found, len(keys.Key) > 0 || !s.RequireKey
}

// newLoginSession opens an ASCII exchange on the START packet's line.
func newLoginSession(start *tacacs.AuthenStart, user string, phase int) *loginSession {
	return &loginSession{user: user, phase: phase, port: start.Port, rem: start.RemAddr}
}

// newEnableSession opens an ASCII service=ENABLE exchange.
func newEnableSession(start *tacacs.AuthenStart, user string, phase int) *loginSession {
	s := newLoginSession(start, user, phase)
	s.enable = true
	return s
}

// serveConn handles one TCP connection. A connection may multiplex sessions
// (single-connect mode), so login state is keyed by session_id.
func (s *Server) serveConn(conn net.Conn) {
	trace := os.Getenv("HALOCTA_TRACE") != ""
	defer conn.Close()
	s.Stats.ActiveConns.Add(1)
	s.Stats.TotalConns.Add(1)
	defer s.Stats.ActiveConns.Add(-1)
	remote, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	keys, keySource, devName, devFound, keyed := s.keysFor(remote)
	if !keyed {
		// Nothing to decrypt with: a device that was never given a key.
		// Say so rather than fail each packet silently.
		s.Log.Error("no key for this device: it is refused until it has one of its own or of its range",
			"remote", remote, "device", devName, "device_found", devFound)
		s.Stats.UnkeyedConns.Add(1)
		return
	}
	// The keys are the address's own entry's; the device said is the
	// device, one with several addresses being one.
	if device, _, ok := s.Snap.Get().DeviceByIP(remote); ok {
		devName = device.Name
	}
	s.Log.Info("tacacs connection", "remote", remote, "device", devName, "device_found", devFound,
		"key_source", keySource, "previous_key", len(keys.Previous) > 0)
	c := &tacacs.Conn{RW: conn, Key: keys.Key, PreviousKey: keys.Previous}
	sessions := map[uint32]*loginSession{}
	// The address the device sent to, as it sees it: the entry to put a
	// new key into is the one that names this.
	server, _, _ := net.SplitHostPort(conn.LocalAddr().String())
	for {
		h, body, err := c.ReadPacket()
		if err != nil {
			return
		}
		used := keys.Key // which key the device sent with
		if c.OpenedWithPrevious {
			used = keys.Previous
		}
		s.noteConn(remote, connNote{key: used, server: server})
		// Client→server packets carry odd sequence numbers; anything else
		// means desynchronized framing, so drop the connection.
		if h.SeqNo%2 != 1 {
			s.Log.Warn("even seq_no from client, closing", "session", h.SessionID, "seq", h.SeqNo)
			return
		}
		var resp []byte
		if trace && h.Type != tacacs.TypeAuthen {
			s.Log.Info("trace req", "type", h.Type.String(), "hdr", fmt.Sprintf("% x", h.Marshal()), "body", fmt.Sprintf("% x", body))
		}
		switch h.Type {
		case tacacs.TypeAuthen:
			s.Stats.AuthenTotal.Add(1)
			resp, err = s.handleAuthen(h, body, sessions, remote)
			if err == nil {
				if reply, e := tacacs.DecodeAuthenReply(resp); e == nil {
					// Count outcomes only. A prompt (GETUSER, GETPASS,
					// GETDATA) is a step of an interactive login, not a
					// result: every ASCII login asks for the password,
					// so counting prompts as failures reports a healthy
					// device as failing on each successful login.
					switch reply.Status {
					case tacacs.AuthenStatusPass:
						s.Stats.AuthenPass.Add(1)
					case tacacs.AuthenStatusFail, tacacs.AuthenStatusError, tacacs.AuthenStatusRestart:
						s.Stats.AuthenFail.Add(1)
					}
				}
			}
		case tacacs.TypeAuthor:
			s.Stats.AuthorTotal.Add(1)
			resp, err = s.handleAuthor(h, body, remote)
			if err == nil {
				if r, e := tacacs.DecodeAuthorResponse(resp); e == nil {
					if r.Status == tacacs.AuthorStatusPassAdd || r.Status == tacacs.AuthorStatusPassRepl {
						s.Stats.AuthorPass.Add(1)
					} else {
						s.Stats.AuthorFail.Add(1)
					}
				}
			}
		case tacacs.TypeAcct:
			s.Stats.AcctTotal.Add(1)
			resp, err = s.handleAcct(h, body, remote)
		}
		if err != nil {
			// Malformed body: framing state cannot be trusted anymore.
			s.Log.Warn("malformed packet, closing", "type", h.Type.String(), "session", h.SessionID, "remote", remote, "err", err)
			return
		}
		reply := replyHeader(h)
		reply.SeqNo = h.SeqNo + 1
		if trace {
			s.Log.Info("trace reply", "hdr", fmt.Sprintf("% x", reply.Marshal()), "body", fmt.Sprintf("% x", resp))
		}
		if err := c.WritePacket(reply, resp); err != nil {
			return
		}
	}
}

// replyHeader mirrors the request's version, type, session and body
// encryption. Replies never need the single-connect flag: it is a client
// hint about the connection, not a per-packet property.
func replyHeader(req tacacs.Header) tacacs.Header {
	return tacacs.Header{
		Major:     tacacs.VersionMajor,
		Minor:     req.Minor,
		Type:      req.Type,
		Flags:     req.Flags & tacacs.FlagUnencrypted,
		SessionID: req.SessionID,
	}
}

// handleAuthen processes authentication START and CONTINUE bodies. The first
// packet of a session is a START; further packets are CONTINUEs.
func (s *Server) handleAuthen(h tacacs.Header, body []byte, sessions map[uint32]*loginSession, remote string) ([]byte, error) {
	if sess, ok := sessions[h.SessionID]; ok {
		return s.handleAuthenContinue(h, body, sess, sessions, remote)
	}

	start, err := tacacs.DecodeAuthenStart(body)
	if err != nil {
		return nil, err
	}
	// Platforms may append their AAA domain ("user@default_admin").
	start.User = s.Snap.Get().Directory.Canonical(context.Background(), start.User)
	s.Log.Info("authen start", "session", h.SessionID, "user", start.User,
		"type", fmt.Sprintf("%d", start.Type), "port", start.Port, "rem", start.RemAddr)

	switch {
	case start.Action != tacacs.AuthenLogin:
		return authenError("unsupported action"), nil

	case start.Service == tacacs.AuthenServiceEnable && start.Type == tacacs.AuthenTypePAP:
		// Enable mode: the device asks "can this user elevate to enable?"
		// with the enable password in Data (PAP) or via GETPASS (ASCII).
		return s.handleEnableAuthen(h, start, string(start.Data), remote), nil

	case start.Service == tacacs.AuthenServiceEnable && start.Type == tacacs.AuthenTypeASCII:
		// Interactive enable: the password arrives in a CONTINUE and is
		// checked by handleEnableAuthen, exactly like the PAP variant.
		if start.User == "" {
			sessions[h.SessionID] = newEnableSession(start, "", 0)
			return getUser("User Name: "), nil
		}
		sessions[h.SessionID] = newEnableSession(start, start.User, 1)
		return getPass("Enable Password: "), nil

	case start.Type == tacacs.AuthenTypePAP:
		return s.loginPassword(newLoginSession(start, start.User, 1), remote, "pap", string(start.Data)), nil
	case start.Type == tacacs.AuthenTypeASCII:
		if start.User != "" {
			sessions[h.SessionID] = newLoginSession(start, start.User, 1)
			return getPass("Password: "), nil
		}
		sessions[h.SessionID] = newLoginSession(start, "", 0)
		return getUser("User Name: "), nil
	default:
		return authenError("unsupported authentication type"), nil
	}
}

func tacacsLoginMFA(snap *snapshot.Snapshot, username, remote string, user snapshot.Resolved, now time.Time) model.MFAMode {
	dev, entry, _ := snap.DeviceByIP(remote)
	match := snap.Policies.Evaluate(policy.Request{Username: username, UserGroups: user.Groups, Device: dev.Name, DeviceEntry: entry.Name, DeviceIP: remote, DeviceGroups: dev.Groups, Protocol: "tacacs", Time: now, UserLoc: user.Loc})
	if match.Allowed {
		return snap.MFAProtocols.Effective("tacacs", match.Outputs.MFA)
	}
	return snap.MFAProtocols.Effective("tacacs", "")
}

// A numeric suffix is interpreted as a code only when the resolved account
// is enrolled and its effective policy requires MFA.
func splitLoginCode(input string) (string, string) {
	if len(input) <= 6 {
		return input, ""
	}
	code := input[len(input)-6:]
	for i := range len(code) {
		if code[i] < '0' || code[i] > '9' {
			return input, ""
		}
	}
	return input[:len(input)-6], code
}

func (s *Server) loginPassword(sess *loginSession, remote, method, input string) []byte {
	if s.locked(sess.user) {
		s.logAuth(remote, sess.port, sess.rem, sess.user, method, "locked", "")
		return fail()
	}
	snap, now := s.Snap.Get(), time.Now()
	prefix, code := splitLoginCode(input)
	needsOTP := func(user snapshot.Resolved) bool {
		return tacacsLoginMFA(snap, sess.user, remote, user, now).NeedsOTP(user.MFASecret != "")
	}
	res, verdict := snap.Directory.CheckWithPassword(context.Background(), sess.user, input, func(user snapshot.Resolved) string {
		if code != "" && user.MFASecret != "" && needsOTP(user) {
			return prefix
		}
		return input
	})
	if verdict != snapshot.VerdictGranted {
		s.refuseLogin(verdict, remote, sess.port, sess.rem, sess.user, method)
		return fail()
	}
	logResult := func(result, reason string) {
		s.logAuthBy(res.Source, remote, sess.port, sess.rem, sess.user, method, result, reason)
	}
	if !needsOTP(res) {
		logResult("success", "")
		return pass()
	}
	if res.MFASecret == "" {
		logResult("denied", "MFA enrollment required")
		return fail()
	}
	if code != "" {
		if snap.Version == s.Snap.Get().Version && !model.AccessBlocked(false, res.ExpiresAt) && otp.Verify(res.MFASecret, code, time.Now()) {
			logResult("success", "mfa")
			return pass()
		}
		s.noteFailure(sess.user)
		logResult("mfa_fail", "")
		return fail()
	}
	if method == "ascii" {
		sess.phase = 2
		sess.mfaSecret, sess.mfaSource, sess.mfaExpires, sess.mfaVersion = res.MFASecret, res.Source, res.ExpiresAt, snap.Version
		return getData("Verification code: ")
	}
	logResult("denied", "Append the six-digit verification code to the password")
	return fail()
}

func (s *Server) handleAuthenContinue(h tacacs.Header, body []byte, sess *loginSession, sessions map[uint32]*loginSession, remote string) ([]byte, error) {
	cont, err := tacacs.DecodeAuthenContinue(body)
	if err != nil {
		return nil, err
	}
	if cont.Abort {
		delete(sessions, h.SessionID)
		return fail(), nil
	}
	switch sess.phase {
	case 0:
		sess.user = s.Snap.Get().Directory.Canonical(context.Background(), cont.UserMsg)
		sess.phase = 1
		return getPass("Password: "), nil
	case 1:
		if sess.enable {
			// The enable password arrived: run it through the enable
			// checks (policy, profile secret) with the START's line.
			delete(sessions, h.SessionID)
			start := &tacacs.AuthenStart{
				Action: tacacs.AuthenLogin, Type: tacacs.AuthenTypeASCII,
				Service: tacacs.AuthenServiceEnable,
				User:    sess.user, Port: sess.port, RemAddr: sess.rem,
			}
			return s.handleEnableAuthen(h, start, cont.UserMsg, remote), nil
		}
		reply := s.loginPassword(sess, remote, "ascii", cont.UserMsg)
		if sess.phase != 2 {
			delete(sessions, h.SessionID)
		}
		return reply, nil
	case 2:
		defer delete(sessions, h.SessionID)
		if !model.AccessBlocked(false, sess.mfaExpires) && sess.mfaVersion == s.Snap.Get().Version && otp.Verify(sess.mfaSecret, cont.UserMsg, time.Now()) {
			// The challenge retains the identity source used for the password.
			s.logAuthBy(sess.mfaSource, remote, sess.port, sess.rem, sess.user, "ascii", "success", "mfa")
			return pass(), nil
		}
		s.noteFailure(sess.user)
		s.logAuth(remote, sess.port, sess.rem, sess.user, "ascii", "mfa_fail", "")
		return fail(), nil
	default:
		delete(sessions, h.SessionID)
		return authenError("bad session state"), nil
	}
}

// handleAuthor runs the policy engine over one authorization request.
func (s *Server) handleAuthor(h tacacs.Header, body []byte, remote string) ([]byte, error) {
	req, err := tacacs.DecodeAuthorRequest(body)
	if err != nil {
		return nil, err
	}
	pairs := tacacs.ParseAVPairs(req.Args)
	snap := s.Snap.Get()
	req.User = snap.Directory.Canonical(context.Background(), req.User)
	s.Log.Info("author request", "session", h.SessionID, "user", req.User,
		"args", strings.Join(req.Args, " "))

	dev, entry, _ := snap.DeviceByIP(remote)
	fortigate := strings.EqualFold(dev.Vendor, "fortinet") || strings.EqualFold(dev.Vendor, "fortigate")
	service, _ := tacacs.Get(pairs, "service")
	if service != "shell" && !(fortigate && service == "fortigate") {
		s.logAuthz(remote, req.User, "", req, h, "exec", "", "deny", "service not permitted", "", "")
		return authorFail("service not permitted"), nil
	}

	// Groups come from the directory: local table first, then LDAP
	// (docs/design.md section 4.2) — directory users get policy treatment
	// identical to local ones.
	resolved, found := snap.Directory.Lookup(context.Background(), req.User)
	cmd, hasCmd := tacacs.Get(pairs, "cmd")
	// NX-OS sends its exec authorization request with an EMPTY cmd=
	// attribute (plus cisco-av-pair*shell:roles*); that is a session
	// grant, not a command check.
	if hasCmd && cmd == "" {
		hasCmd = false
	}
	kind := "exec"
	if hasCmd {
		kind = "command"
	}
	if !found || resolved.Blocked {
		s.logAuthz(remote, req.User, dev.Name, req, h, kind, cmd, "deny", "account unavailable", "", "")
		return authorFail("account unavailable"), nil
	}
	res := snap.Policies.Evaluate(policy.Request{
		Username:     req.User,
		UserGroups:   resolved.Groups,
		Device:       dev.Name,
		DeviceEntry:  entry.Name,
		DeviceIP:     remote,
		DeviceGroups: dev.Groups,
		Protocol:     "tacacs",
		Time:         time.Now(),
		UserLoc:      resolved.Loc,
	})
	if !res.Allowed {
		s.Log.Info("author denied by policy", "user", req.User, "device", dev.Name)
		s.logAuthz(remote, req.User, dev.Name, req, h, kind, cmd, "deny", "no matching policy", "", "")
		return authorFail("not authorized"), nil
	}
	// FortiOS authorizes administrator sessions by access profile. Return
	// only server-configured AVs, replacing any values the client proposed.
	profiles := tacacs.GetAll(tacacs.ParseAVPairs(res.Outputs.Args), "admin_prof")
	if fortigate || len(profiles) > 0 {
		reason := ""
		switch {
		case !fortigate || service != "fortigate":
			reason = "FortiGate profile requires a FortiGate device and service=fortigate"
		case len(profiles) != 1 || strings.TrimSpace(profiles[0]) == "":
			reason = "select a FortiGate administrator access profile"
		case res.HasCommandRules:
			reason = "FortiGate command permissions must be set in its access profile"
		case hasCmd || slices.ContainsFunc(req.Args, func(a string) bool { return strings.HasPrefix(a, "cmd*") && a != "cmd*" }):
			reason = "FortiGate administrator profile authorizes sessions only"
		}
		if reason != "" {
			s.logAuthz(remote, req.User, dev.Name, req, h, kind, cmd, "deny", reason, res.PolicyName, "")
			return authorFail(reason), nil
		}
		args := []string{"service=fortigate", "admin_prof=" + profiles[0]}
		for _, p := range tacacs.ParseAVPairs(res.Outputs.Args) {
			if (p.Name == "memberof" || p.Name == "vdom") && p.Value != "" {
				args = append(args, p.String())
			}
		}
		s.logAuthz(remote, req.User, dev.Name, req, h, "exec", "", "permit", "", res.PolicyName, strings.Join(args, ", "))
		return (&tacacs.AuthorResponse{Status: tacacs.AuthorStatusPassRepl, Args: args}).Encode(), nil
	}
	if !hasCmd {
		// Exec-session authorization: the granted shell (privilege etc.).
		args := tacacs.ShellArgs(dev.Vendor, policy.PrivLvl(res), res.Outputs.Args)
		// Request-driven NX-OS support: the device asks for its role
		// attribute by name, so answer it even if the device record is
		// still registered with the generic cisco vendor.
		if !isNXOS(dev.Vendor) && slices.ContainsFunc(req.Args, func(a string) bool { return strings.Contains(a, "shell:roles") }) {
			args = append(args, tacacs.NXOSArgs(res.Outputs.Args)...)
		}
		s.logAuthz(remote, req.User, dev.Name, req, h, "exec", "", "permit", "", res.PolicyName, strings.Join(args, ", "))
		return authorPass(args), nil
	}
	// Command sets match the full command line: "show" plus its cmd-arg
	// arguments form one string ("show running-config"). The <cr> marker
	// some devices append is not part of the line.
	line := cmd
	for _, a := range tacacs.GetAll(pairs, "cmd-arg") {
		if a == "<cr>" {
			continue
		}
		line += " " + a
	}
	if !snap.Policies.AllowCommand(res, line) {
		s.Log.Info("command denied by policy", "user", req.User, "cmd", line)
		s.logAuthz(remote, req.User, dev.Name, req, h, "command", line, "deny", "command not permitted", res.PolicyName, "")
		return authorFail("command not permitted"), nil
	}
	s.logAuthz(remote, req.User, dev.Name, req, h, "command", line, "permit", "", res.PolicyName, "")
	return authorPass(nil), nil
}

// handleEnableAuthen validates an enable-mode password against the matched
// policy's profile (or the user's own password when the profile has no
// dedicated enable secret — the common Cisco pattern).
func (s *Server) handleEnableAuthen(h tacacs.Header, start *tacacs.AuthenStart, password, remote string) []byte {
	snap := s.Snap.Get()
	if s.locked(start.User) {
		s.logAuth(remote, start.Port, start.RemAddr, start.User, "enable", "locked", "")
		return fail()
	}

	// Resolve the user's groups for policy matching.
	user, found := snap.Directory.Lookup(context.Background(), start.User)
	if !found {
		s.noteFailure(start.User)
		s.logAuth(remote, start.Port, start.RemAddr, start.User, "enable", "invalid", "user not found")
		return fail()
	}

	// Match a TACACS+ policy to find the profile.
	dev, entry, _ := snap.DeviceByIP(remote)
	res := snap.Policies.Evaluate(policy.Request{
		Username: start.User, UserGroups: user.Groups,
		Device: dev.Name, DeviceEntry: entry.Name, DeviceIP: remote, DeviceGroups: dev.Groups,
		Protocol: "tacacs", Time: time.Now(),
		UserLoc: user.Loc,
	})
	if !res.Allowed {
		s.logAuth(remote, start.Port, start.RemAddr, start.User, "enable", "denied", "no matching policy")
		return fail()
	}

	// Profile enable secret takes priority; empty falls back to user password.
	if ref := res.Outputs.TacacsProfileRef; ref != "" {
		for _, pr := range snap.TacacsProfiles {
			if pr.Name == ref && pr.EnablePassword != "" {
				if password == pr.EnablePassword {
					s.logAuth(remote, start.Port, start.RemAddr, start.User, "enable", "success", "profile secret")
					return pass()
				}
				s.noteFailure(start.User)
				s.logAuth(remote, start.Port, start.RemAddr, start.User, "enable", "invalid", "")
				return fail()
			}
		}
	}

	// Fallback: user's own password doubles as the enable password.
	who, verdict := snap.Directory.Check(context.Background(), start.User, password)
	if verdict == snapshot.VerdictGranted {
		s.logAuthBy(who.Source, remote, start.Port, start.RemAddr, start.User, "enable", "success", "user password")
		return pass()
	}
	s.refuseLogin(verdict, remote, start.Port, start.RemAddr, start.User, "enable")
	return fail()
}

// refuseLogin records a login that was not granted. One that could not be
// checked — no identity source could be asked — is not held against the
// user (snapshot.VerdictUnverifiable): during a directory outage a user
// who keeps trying is not guessing passwords, and must not be locked out
// of an account that is fine once the directory is back.
func (s *Server) refuseLogin(verdict snapshot.Verdict, nas, port, rem, username, method string) {
	if verdict == snapshot.VerdictUnverifiable {
		s.logAuth(nas, port, rem, username, method, "error", "no identity source could be asked")
		return
	}
	s.noteFailure(username)
	s.logAuth(nas, port, rem, username, method, "invalid", "")
}

func (s *Server) handleAcct(h tacacs.Header, body []byte, remote string) ([]byte, error) {
	req, err := tacacs.DecodeAcctRequest(body)
	if err != nil {
		return nil, err
	}
	req.User = s.Snap.Get().Directory.Canonical(context.Background(), req.User)
	ev := model.AcctEvent{
		Time:     time.Now(),
		Protocol: "tacacs",
		NAS:      remote,
		Session:  h.SessionID,
		Username: req.User,
		Port:     req.Port,
		RemAddr:  req.RemAddr,
		Args:     req.Args,
	}
	switch req.Flags & (tacacs.AcctFlagStart | tacacs.AcctFlagStop | tacacs.AcctFlagWatchdog) {
	case tacacs.AcctFlagStart:
		ev.Kind = "start"
	case tacacs.AcctFlagStop:
		ev.Kind = "stop"
	case tacacs.AcctFlagWatchdog:
		ev.Kind = "update"
		ev.Args = nil // A watchdog without START carries no update (RFC 8907 section 7.2).
	case tacacs.AcctFlagWatchdog | tacacs.AcctFlagStart:
		ev.Kind = "update"
	default:
		return (&tacacs.AcctReply{Status: tacacs.AcctStatusError, ServerMsg: "invalid accounting flags"}).Encode(), nil
	}
	for _, a := range ev.Args {
		if v, ok := strings.CutPrefix(a, "cmd="); ok {
			ev.Cmd = v
		}
	}
	if s.Acct != nil {
		s.Acct.Record(ev)
	}
	if s.Sessions != nil {
		id := strconv.FormatUint(uint64(h.SessionID), 10)
		switch ev.Kind {
		case "start", "update":
			// A watchdog can also reestablish an active session after a restart.
			s.Sessions.Start(context.Background(), session.Entry{
				Protocol: "tacacs", ID: id, Username: req.User,
				NAS: remote, Port: req.Port,
			})
		case "stop":
			s.Sessions.Stop(context.Background(), "tacacs", id)
			// Cisco IOS exec accounting re-issues the session_id on stop,
			// so the direct removal above usually misses. Clear by
			// user+NAS as the best-effort fallback.
			s.sessionStopByUser(req.User, remote)
		}
	}
	s.Log.Info("acct", "session", h.SessionID, "kind", ev.Kind, "user", req.User, "cmd", ev.Cmd)
	return (&tacacs.AcctReply{Status: tacacs.AcctStatusSuccess}).Encode(), nil
}

func isNXOS(vendor string) bool { return vendor == "cisco-nxos" || vendor == "nxos" }

func authenError(msg string) []byte {
	return (&tacacs.AuthenReply{Status: tacacs.AuthenStatusError, ServerMsg: msg}).Encode()
}

func pass() []byte {
	return (&tacacs.AuthenReply{Status: tacacs.AuthenStatusPass}).Encode()
}

func fail() []byte {
	return (&tacacs.AuthenReply{Status: tacacs.AuthenStatusFail}).Encode()
}

func getUser(prompt string) []byte {
	return (&tacacs.AuthenReply{Status: tacacs.AuthenStatusGetUser, ServerMsg: prompt}).Encode()
}

func getData(prompt string) []byte {
	return (&tacacs.AuthenReply{Status: tacacs.AuthenStatusGetData, ServerMsg: prompt}).Encode()
}

func getPass(prompt string) []byte {
	return (&tacacs.AuthenReply{
		Status:    tacacs.AuthenStatusGetPass,
		Flags:     tacacs.AuthenReplyFlagNOECHO,
		ServerMsg: prompt,
	}).Encode()
}

func authorPass(args []string) []byte {
	return (&tacacs.AuthorResponse{Status: tacacs.AuthorStatusPassAdd, Args: args}).Encode()
}

func authorFail(msg string) []byte {
	return (&tacacs.AuthorResponse{Status: tacacs.AuthorStatusFail, ServerMsg: msg}).Encode()
}
