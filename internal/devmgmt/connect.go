package devmgmt

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// legacy are the algorithms of devices that were never updated: RSA keys
// signed with SHA-1, CBC ciphers, the old Diffie-Hellman groups. They are
// tried only when the current ones found no common ground — which is
// settled before anything is authenticated, so the retry costs no failed
// login. (Five of those lock an account.)
var legacy = ssh.Config{
	KeyExchanges: []string{
		"curve25519-sha256", "curve25519-sha256@libssh.org", "diffie-hellman-group14-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1",
	},
	Ciphers: []string{
		"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com",
		"aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-cbc", "aes256-cbc", "3des-cbc",
	},
}
var legacyHostKeys = []string{
	"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
	"rsa-sha2-512", "rsa-sha2-256", "ssh-rsa",
}

// algorithmErr recognizes a handshake that failed for want of a common
// algorithm, as against one that failed on the account.
func algorithmErr(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "common algorithm") || strings.Contains(msg, "no common host key") ||
		strings.Contains(msg, "algorithm") && !strings.Contains(msg, "authenticat")
}

func loginRefused(err error) bool {
	return strings.Contains(err.Error(), "unable to authenticate") ||
		strings.Contains(err.Error(), "no supported methods remain")
}

// hostKeyOf is a device's SSH host key as Target.HostKey takes it: its
// type and the key itself.
func hostKeyOf(key ssh.PublicKey) string {
	return key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
}

// Fingerprint is a host key as a person reads it, for display.
func Fingerprint(hostKey string) string {
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
	if err != nil {
		return ""
	}
	return key.Type() + " " + ssh.FingerprintSHA256(key)
}

// dial connects and authenticates, within ctx.
func dial(ctx context.Context, addr string, config *ssh.ClientConfig) (*ssh.Client, error) {
	conn, err := (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return ssh.NewClient(c, chans, reqs), nil
}

// Connect logs in to a device and returns the session at its prompt.
//
// The device's SSH host key is checked against the one accepted before
// (Target.HostKey); on first contact it is recorded instead. One password
// attempt is made: a refused account is reported, never tried again.
func Connect(ctx context.Context, t Target) (*Session, error) {
	addr := net.JoinHostPort(t.Address, "22")
	if t.Port > 0 {
		addr = net.JoinHostPort(t.Address, strconv.Itoa(t.Port))
	}
	want := strings.TrimSpace(t.HostKey)
	var presented ssh.PublicKey
	config := &ssh.ClientConfig{
		User: t.User,
		Auth: []ssh.AuthMethod{ssh.Password(t.Password)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			presented = key
			if want != "" && hostKeyOf(key) != want {
				return HostKeyMismatch{Key: hostKeyOf(key)}
			}
			return nil
		},
		Timeout: 15 * time.Second,
	}
	client, err := dial(ctx, addr, config)
	if err != nil && algorithmErr(err) {
		config.Config = legacy
		config.HostKeyAlgorithms = legacyHostKeys
		client, err = dial(ctx, addr, config)
	}
	switch {
	case err == nil:
	case errors.Is(err, ErrHostKey):
		return nil, err // a HostKeyMismatch, with the key the device presented
	case loginRefused(err):
		return nil, ErrLogin
	default:
		return nil, fmt.Errorf("devmgmt: could not reach %s: %w", t.Address, err)
	}
	if presented == nil {
		client.Close()
		return nil, fmt.Errorf("devmgmt: %s presented no host key", t.Address)
	}
	s, err := newSession(client, t, hostKeyOf(presented))
	if err != nil {
		return nil, err
	}
	// The caller's time is the session's: when it is up, the connection
	// goes, and whatever waited on the device is answered with that.
	if done := ctx.Done(); done != nil {
		go func() {
			select {
			case <-done:
				client.Close()
			case <-s.ended:
			}
		}()
	}
	return s, nil
}

// trace, when set, sees everything a device sends — for tests that need
// to look at a real one.
var trace func([]byte)

// newSession opens a terminal, reads the device's prompt, and narrows the
// session to that device's prompts.
func newSession(client *ssh.Client, t Target, hostKey string) (*Session, error) {
	sess, err := client.NewSession()
	if err != nil {
		client.Close()
		return nil, err
	}
	// A terminal, without local echo of what is sent.
	if err := sess.RequestPty("vt100", 200, 200, ssh.TerminalModes{ssh.ECHO: 0}); err != nil {
		sess.Close()
		client.Close()
		return nil, fmt.Errorf("devmgmt: %s gives no terminal: %w", t.Address, err)
	}
	out, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, err
	}
	in, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		client.Close()
		return nil, err
	}
	s := &Session{
		client: client, session: sess, stdin: in, timeout: t.Timeout, hostKey: hostKey,
		wake: make(chan struct{}, 1), ended: make(chan struct{}), prompt: promptRe,
	}
	s.follow(out)
	if err := sess.Shell(); err != nil {
		s.Close()
		return nil, err
	}
	// The device answers with a banner and its prompt. "Change now?" is
	// Huawei offering to change the password at first login: not now.
	for range 6 {
		n, text, err := s.wait([]*regexp.Regexp{changeNowRe, promptRe, deniedRe}, s.waitLimit())
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("devmgmt: %s gave no prompt: %w", t.Address, err)
		}
		switch n {
		case 0:
			if err := s.send("N"); err != nil {
				s.Close()
				return nil, err
			}
		case 1:
			s.prompt, s.last = strictPrompt(text), lastLine(text)
			return s, nil
		default:
			s.Close()
			return nil, ErrLogin
		}
	}
	s.Close()
	return nil, fmt.Errorf("devmgmt: %s kept asking to change the password", t.Address)
}
