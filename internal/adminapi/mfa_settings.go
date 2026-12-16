package adminapi

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"halocta/internal/brand"
	"halocta/internal/maildelivery"
	"halocta/internal/model"
	"halocta/internal/store"
)

//go:embed assets/authenticator-downloads.json
var authenticatorStoresJSON []byte

var downloadInstructions = func() string {
	var stores struct{ Android, IOS string }
	if err := json.Unmarshal(authenticatorStoresJSON, &stores); err != nil {
		panic(err)
	}
	return "请先安装 privacyIDEA Authenticator。\nAndroid（Google Play） " + stores.Android + "\niPhone（App Store） " + stores.IOS
}()

func invitationBody(body string) string {
	const marker = "{{app_downloads}}"
	if strings.Contains(body, marker) {
		return strings.ReplaceAll(body, marker, downloadInstructions)
	}
	return strings.TrimRight(body, "\r\n") + "\n\n" + downloadInstructions
}

type enrollmentSettings struct {
	Brand       model.PortalPage    `json:"brand"`
	Mail        maildelivery.Config `json:"mail"`
	BaseURL     string              `json:"base_url"`
	Subject     string              `json:"subject"`
	Body        string              `json:"body"`
	HasPassword bool                `json:"has_password,omitempty"`
}

func defaultEnrollmentSettings() enrollmentSettings {
	return enrollmentSettings{Brand: model.PortalPage{Brand: brand.Auth, Title: "绑定身份验证器", Welcome: "使用工作账号登录，然后用手机完成绑定。", Theme: "ocean"}, Mail: maildelivery.Config{Port: 587, TLSMode: "starttls"}, Subject: "{{company}} · 验证器绑定邀请", Body: "{{username}}，您好：\n\n{{app_downloads}}\n\n请打开以下链接，使用您的工作账号登录并绑定验证器。\n\n{{link}}\n\n链接有效期为 {{minutes}} 分钟。如非本人申请，请联系管理员。\n\n{{company}}"}
}
func (s *Server) enrollmentSettings(ctx context.Context) (enrollmentSettings, error) {
	c := defaultEnrollmentSettings()
	st := s.settingStore()
	if st == nil {
		return c, errors.New("settings unavailable")
	}
	raw, err := st.GetSetting(ctx, "enrollment-delivery")
	if errors.Is(err, store.ErrNotFound) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(raw, &c)
	if c.Brand.Brand == "" {
		c.Brand.Brand = brand.Auth
	}
	return c, err
}
func (s *Server) enrollmentBrand(w http.ResponseWriter, r *http.Request) {
	c, err := s.enrollmentSettings(r.Context())
	if err != nil {
		writeErr(w, 503, "无法读取绑定页设置")
		return
	}
	writeJSON(w, 200, c.Brand)
}
func (s *Server) manageEnrollmentSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, 403, "需要管理员权限")
		return
	}
	c, err := s.enrollmentSettings(r.Context())
	if err != nil {
		writeErr(w, 503, "无法读取邮件设置")
		return
	}
	if r.Method == "PUT" {
		old := c
		c = enrollmentSettings{}
		r.Body = http.MaxBytesReader(w, r.Body, 140<<10)
		if decode(r, &c) != nil {
			writeErr(w, 400, "无效的设置")
			return
		}
		if err := c.Brand.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if c.Mail.Host != "" {
			if err := c.Mail.Validate(); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if c.BaseURL != "" {
			u, e := url.Parse(c.BaseURL)
			if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				writeErr(w, 400, "请输入用户可访问的 HTTPS 绑定站点地址")
				return
			}
		}
		if c.Subject == "" || len(c.Subject) > 240 || strings.ContainsAny(c.Subject, "\r\n") || len(c.Body) > 12000 || !strings.Contains(c.Body, "{{link}}") {
			writeErr(w, 400, "邮件需要单行主题，正文必须包含 {{link}}")
			return
		}
		if c.Mail.Password == "" && c.Mail.Host == old.Mail.Host && c.Mail.User == old.Mail.User && c.Mail.Port == old.Mail.Port && c.Mail.TLSMode == old.Mail.TLSMode {
			c.Mail.Password = old.Mail.Password
		}
		c.HasPassword = false
		data, _ := json.Marshal(c)
		if err := s.settingStore().PutSetting(r.Context(), "enrollment-delivery", data); err != nil {
			writeErr(w, 500, "保存失败")
			return
		}
		s.audit(r, "enrollment.settings", nil)
	}
	c.HasPassword = c.Mail.Password != ""
	c.Mail.Password = ""
	writeJSON(w, 200, c)
}
func (c enrollmentSettings) sendInvitation(a store.MFAIdentity, token, to string) error {
	link := strings.TrimRight(c.BaseURL, "/") + "/#/mfa-enroll/" + token
	subst := strings.NewReplacer("{{company}}", c.Brand.Brand, "{{username}}", a.Username, "{{source}}", a.Source, "{{link}}", link, "{{minutes}}", "15")
	return c.Mail.Send(to, subst.Replace(c.Subject), subst.Replace(invitationBody(c.Body)))
}
func (s *Server) directoryAccess(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Source    string          `json:"source"`
		Principal string          `json:"principal"`
		Field     string          `json:"field"`
		Disabled  *bool           `json:"disabled"`
		ExpiresAt json.RawMessage `json:"expires_at"`
	}
	if decode(r, &in) != nil || in.Source == "" || in.Principal == "" {
		writeErr(w, 400, "请选择用户")
		return
	}
	updateExpiry := in.Field == "" || in.Field == "expiry"
	if (in.Field != "" && in.Field != "status" && in.Field != "expiry") ||
		(in.Field != "expiry" && in.Disabled == nil) || (in.Field == "expiry" && (in.Disabled != nil || in.ExpiresAt == nil)) ||
		(in.Field == "status" && in.ExpiresAt != nil) {
		writeErr(w, 400, "请选择要修改的账号状态或有效期")
		return
	}
	var expiry *time.Time
	if in.ExpiresAt != nil && json.Unmarshal(in.ExpiresAt, &expiry) != nil {
		writeErr(w, 400, "无效的到期时间")
		return
	}
	db, ok := s.Store.(interface {
		SetDirectoryAccess(context.Context, string, string, *bool, *time.Time, bool) error
	})
	if !ok {
		writeErr(w, 503, "用户目录不可用")
		return
	}
	err := db.SetDirectoryAccess(r.Context(), in.Source, in.Principal, in.Disabled, expiry, updateExpiry)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 404, "用户不存在")
		return
	}
	if err != nil {
		writeErr(w, 500, "账号更改保存失败")
		return
	}
	change := map[string]any{"source": in.Source, "principal": in.Principal}
	if in.Disabled != nil {
		change["disabled"] = *in.Disabled
	}
	if updateExpiry {
		change["expires_at"] = expiry
	}
	s.audit(r, "directory-user.access", change)
	s.configChanged(r)
	w.WriteHeader(204)
}
