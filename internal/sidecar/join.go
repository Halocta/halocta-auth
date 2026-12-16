package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
)

const joinRoot = "/run/halocta/joins"

type joinRequest struct {
	Domain, Account, SID string
	Challenge, Response  []byte
}
type joinReply struct {
	Outcome identity.Outcome
	Key     []byte
}

func verifyAtJoin(ctx context.Context, r model.RadiusDomain, account, sid string, challenge, response []byte) ([]byte, identity.Outcome) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	var dial net.Dialer
	conn, err := dial.DialContext(ctx, "unix", filepath.Join(joinRoot, r.Join, "verify.sock"))
	if err != nil {
		return nil, identity.Unreachable
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if err = json.NewEncoder(conn).Encode(joinRequest{r.Domain, account, sid, challenge, response}); err != nil {
		return nil, identity.Unreachable
	}
	var reply joinReply
	if err = json.NewDecoder(io.LimitReader(conn, 1024)).Decode(&reply); err == nil {
		if reply.Outcome == identity.Granted && len(reply.Key) == 16 {
			return reply.Key, identity.Granted
		}
		if reply.Outcome == identity.Denied {
			return nil, identity.Denied
		}
	}
	return nil, identity.Unreachable
}

// ServeJoin runs inside a single domain member, sharing only this private
// socket with the site node. Samba's machine secret stays inside the member.
func ServeJoin(ctx context.Context, path string) error {
	// The entrypoint gives each member its own directory, accessible only by
	// root. An ungraceful container exit can leave its socket inode behind.
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("join socket path is occupied")
		}
		conn, dialErr := net.DialTimeout("unix", path, time.Second)
		if dialErr == nil {
			conn.Close()
			return errors.New("join point already running")
		}
		if !errors.Is(dialErr, syscall.ECONNREFUSED) {
			return dialErr
		}
		if err = os.Remove(path); err != nil {
			return err
		}
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer ln.Close()
	if err = os.Chmod(path, 0600); err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	slots := make(chan struct{}, 32)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				var q joinRequest
				if json.NewDecoder(io.LimitReader(conn, 2048)).Decode(&q) != nil || q.Domain == "" || len(q.Domain) > 15 || q.Account == "" || len(q.Account) > 256 || len(q.Challenge) != 8 || len(q.Response) != 24 {
					return
				}
				// Check the SID before forwarding the challenge. A mismatched
				// LDAP source and machine membership must never grant another account's groups.
				checkCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				defer cancel()
				raw, err := exec.CommandContext(checkCtx, "/usr/bin/wbinfo", "--name-to-sid", q.Domain+"\\"+q.Account).Output()
				fields := strings.Fields(string(raw))
				if err != nil || len(fields) == 0 || fields[0] != q.SID {
					_ = json.NewEncoder(conn).Encode(joinReply{Outcome: identity.Unreachable})
					return
				}
				key, outcome := (Winbind{Domain: q.Domain}).verify(checkCtx, q.Account, q.Challenge, q.Response)
				defer clear(key)
				_ = json.NewEncoder(conn).Encode(joinReply{outcome, key})
			}()
		default:
			conn.Close()
		}
	}
}
