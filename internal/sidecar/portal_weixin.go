package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"halocta/internal/model"
)

// WeCom's access token belongs to one application. Keep it out of the
// session lock and invalidate it when that site's credentials change.
type weComTokenCache struct {
	mu      sync.Mutex
	app     [sha256.Size]byte
	token   string
	expires time.Time
}

// These APIs put credentials in the query. Never return the request URL,
// transport errors or upstream response text to the browser or logs.
func weixinJSON(ctx context.Context, endpoint string, query url.Values, out any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?"+query.Encode(), nil)
	if err != nil {
		return false
	}
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	const limit = 64 << 10
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	return err == nil && len(data) <= limit && json.Unmarshal(data, out) == nil
}

func weChatIdentity(ctx context.Context, app model.PortalApp, code string) (string, error) {
	if code == "" {
		return "", errors.New("微信授权已取消或未完成")
	}
	if !app.ValidIDs("wechat") || app.Secret == "" {
		return "", errors.New("本门户尚未配置微信网站应用")
	}
	q := url.Values{"appid": {app.ClientID}, "secret": {app.Secret}, "code": {code}, "grant_type": {"authorization_code"}}
	var auth struct {
		ErrCode int
		Token   string `json:"access_token"`
		OpenID  string
	}
	if !weixinJSON(ctx, "https://api.weixin.qq.com/sns/oauth2/access_token", q, &auth) ||
		auth.ErrCode != 0 || auth.Token == "" || strings.TrimSpace(auth.OpenID) == "" {
		return "", errors.New("微信授权码验证失败")
	}
	// An OpenID is scoped to a single app. Neither the raw identifier nor the
	// token is needed for subsequent policy checks, logs or gateway grants.
	subject := sha256.Sum256([]byte(app.ClientID + "\x00" + auth.OpenID))
	return "wechat:" + hex.EncodeToString(subject[:]), nil
}

const weComAPI = "https://qyapi.weixin.qq.com/cgi-bin/"

func (cache *weComTokenCache) get(ctx context.Context, c PortalConfig, rejected string) (string, error) {
	app := sha256.Sum256([]byte(c.WeComCorp + "\x00" + c.WeComAgent + "\x00" + c.WeComSecret))
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.app == app && cache.token != rejected && time.Now().Before(cache.expires) {
		return cache.token, nil
	}
	cache.token, cache.expires = "", time.Time{}
	var result struct {
		ErrCode int
		Token   string `json:"access_token"`
		TTL     int    `json:"expires_in"`
	}
	q := url.Values{"corpid": {c.WeComCorp}, "corpsecret": {c.WeComSecret}}
	if !weixinJSON(ctx, weComAPI+"gettoken", q, &result) || result.ErrCode != 0 || result.Token == "" {
		return "", errors.New("企业微信应用认证失败")
	}
	if result.TTL > 60 {
		cache.app, cache.token = app, result.Token
		cache.expires = time.Now().Add(time.Duration(min(result.TTL, 7200)-60) * time.Second)
	}
	return result.Token, nil
}

func (p *Portal) weComIdentity(ctx context.Context, c PortalConfig, code string) (string, error) {
	if code == "" {
		return "", errors.New("企业微信授权已取消或未完成")
	}
	if len(code) > 512 {
		return "", errors.New("企业微信授权码验证失败")
	}
	rejected := ""
	for {
		token, err := p.weComTokens.get(ctx, c, rejected)
		if err != nil {
			return "", err
		}
		var user struct {
			ErrCode int
			UserID  string
		}
		q := url.Values{"access_token": {token}, "code": {code}}
		if !weixinJSON(ctx, weComAPI+"auth/getuserinfo", q, &user) {
			return "", errors.New("企业微信授权码验证失败")
		}
		// The provider can expire an application token before its stated TTL.
		if rejected == "" && (user.ErrCode == 40014 || user.ErrCode == 42001) {
			rejected = token
			continue
		}
		// Nonmembers receive openid/external_userid instead of a member userid.
		if user.ErrCode != 0 || strings.TrimSpace(user.UserID) == "" {
			return "", errors.New("未取得企业微信成员身份")
		}
		return "wecom:" + c.WeComCorp + ":" + user.UserID, nil
	}
}
