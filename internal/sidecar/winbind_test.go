package sidecar

import (
	"halocta/internal/identity"
	"testing"
)

func TestWinbindRequiresProofAndCompletedReply(t *testing.T) {
	for _, tt := range []struct {
		reply  string
		result identity.Outcome
	}{
		{"Authenticated: Yes\nUser-Session-Key: 0123456789ABCDEF0123456789ABCDEF\n.\n", identity.Granted},
		{"Authenticated: Yes\n.\n", identity.Unreachable},
		{"Authenticated: Yes\nUser-Session-Key: 00\n.\n", identity.Unreachable},
		{"Authenticated: Yes\nUser-Session-Key: 0123456789ABCDEF0123456789ABCDEF\n", identity.Unreachable},
		{"Authenticated: No\nAuthentication-Error: NT_STATUS_LOGON_FAILURE\n.\n", identity.Denied},
		{"Authenticated: No\nAuthentication-Error: When trying to update a password, this return status indicates that the value provided as the current password is not correct.\n.\n", identity.Denied},
		{"Authenticated: No\nAuthentication-Error: winbind is unavailable\n.\n", identity.Unreachable},
	} {
		_, got := winbindResult([]byte(tt.reply))
		if got != tt.result {
			t.Errorf("got %v, want %v", got, tt.result)
		}
	}
}
