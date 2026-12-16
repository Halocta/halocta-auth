package model

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// PortalPass is a site-local visitor credential for the Portal only. Hash is
// sent exclusively to the site's RADIUS nodes, never in management responses.
type PortalPass struct {
	Username  string    `json:"username"`
	Hash      string    `json:"hash,omitempty"`
	Minutes   int       `json:"minutes"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (p PortalPass) Validate(now time.Time) error {
	if !ValidLocalUsername(p.Username) {
		return errors.New("访客账号须为 1–64 位字母、数字、点、下划线、@ 或连字符")
	}
	if p.Minutes < 1 || p.Minutes > 1440 {
		return errors.New("每次连接时长须为 1–1440 分钟的整数")
	}
	if !p.ExpiresAt.After(now) {
		return errors.New("请填写晚于当前时间的访客账号到期时间")
	}
	return nil
}

func ValidPortalPassPassword(password string) bool {
	return len(password) >= 8 && len(password) <= 256 && utf8.ValidString(password) &&
		strings.TrimSpace(password) != "" && strings.IndexFunc(password, unicode.IsControl) < 0
}
