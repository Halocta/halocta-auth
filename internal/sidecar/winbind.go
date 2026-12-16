package sidecar

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"halocta/internal/identity"
)

// Winbind pairs one AD identity source with the domain of this site's Samba member.
type Winbind struct {
	Source string
	Domain string
}

func (w Winbind) account(name string) (string, bool) {
	if prefix, user, ok := strings.Cut(name, "\\"); ok {
		if !strings.EqualFold(w.Domain, prefix) {
			return "", false
		}
		name = user
	}
	return name, name != "" && len(name) <= 256 && !strings.ContainsAny(name, "\x00\r\n\\")
}

// verify uses Samba's line-based helper over private pipes. The domain member
// proves the response; its user session key is used only for MS-CHAP2-Success.
func (w Winbind) verify(ctx context.Context, name string, challenge, response []byte) ([]byte, identity.Outcome) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/ntlm_auth", "--helper-protocol=ntlm-server-1", "--allow-mschapv2")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("Username:: %s\nNT-Domain:: %s\nLANMAN-Challenge: %x\nNT-Response: %x\nRequest-User-Session-Key: Yes\n.\n", base64.StdEncoding.EncodeToString([]byte(name)), base64.StdEncoding.EncodeToString([]byte(w.Domain)), challenge, response))
	out, err := cmd.Output()
	defer clear(out)
	// Only a complete helper reply received before the deadline can grant access.
	if ctx.Err() != nil || (err != nil && len(out) == 0) {
		return nil, identity.Unreachable
	}
	return winbindResult(out)
}

func winbindResult(out []byte) ([]byte, identity.Outcome) {
	var authenticated, refused, credentialError bool
	var key []byte
	for _, line := range bytes.Split(bytes.TrimSpace(out), []byte("\n")) {
		switch {
		case bytes.Equal(line, []byte("Authenticated: Yes")):
			authenticated = true
		case bytes.Equal(line, []byte("Authenticated: No")):
			refused = true
		case bytes.HasPrefix(line, []byte("Authentication-Error: ")):
			msg := strings.ToLower(string(line))
			for _, reason := range []string{"nt_status_logon_failure", "nt_status_wrong_password", "nt_status_account_disabled", "nt_status_account_locked_out", "nt_status_password_expired", "logon failure", "wrong password", "the value provided as the current password is not correct"} {
				if strings.Contains(msg, reason) {
					credentialError = true
					break
				}
			}
		case bytes.HasPrefix(line, []byte("User-Session-Key: ")):
			k, err := hex.DecodeString(string(line[len("User-Session-Key: "):]))
			if err != nil || len(k) != 16 {
				return nil, identity.Unreachable
			}
			key = k
		case bytes.Equal(line, []byte(".")):
			if authenticated && !refused && len(key) == 16 {
				return key, identity.Granted
			}
			if refused && !authenticated && credentialError {
				return nil, identity.Denied
			}
			return nil, identity.Unreachable
		}
	}
	return nil, identity.Unreachable
}
