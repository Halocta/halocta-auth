package model

import (
	"strings"
	"testing"
	"time"
)

func TestPortalPassValidation(t *testing.T) {
	now := time.Now()
	p := PortalPass{Username: "guest-01@event", Minutes: 1, ExpiresAt: now.Add(time.Hour)}
	for _, minutes := range []int{0, 1, 1440, 1441} {
		p.Minutes = minutes
		if (p.Validate(now) == nil) != (minutes == 1 || minutes == 1440) {
			t.Errorf("minutes %d", minutes)
		}
	}
	p.Minutes = 30
	for _, name := range []string{"", "bad name", "x/y", strings.Repeat("x", 65)} {
		p.Username = name
		if p.Validate(now) == nil {
			t.Errorf("invalid guest username %q", name)
		}
	}
	p.Username = "visitor"
	for _, expiry := range []time.Time{{}, now, now.Add(-time.Second)} {
		p.ExpiresAt = expiry
		if p.Validate(now) == nil {
			t.Error("accepted expired pass")
		}
	}
	for _, bad := range []string{"seven77", "        ", "abcdefgh\x00", "abcdefgh\n", strings.Repeat("x", 257)} {
		if ValidPortalPassPassword(bad) {
			t.Error("accepted invalid visitor password")
		}
	}
	for _, valid := range []string{"12345678", "密码测试", strings.Repeat("a", 256)} {
		if !ValidPortalPassPassword(valid) {
			t.Error("rejected valid visitor password")
		}
	}
}
