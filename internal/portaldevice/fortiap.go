package portaldevice

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
)

// FortiAPBridge binds one SSID to allowed redirect parameters. These values
// never select a credential destination. Only the configured origin can do so.
type FortiAPBridge struct {
	FGTAuth       bool     `json:"fgtauth,omitempty"`
	AccessPoints  []string `json:"access_points"`
	CheckOnly     bool     `json:"check_only,omitempty"`
	PostPath      string   `json:"post_path,omitempty"`
	SessionField  string   `json:"session_field,omitempty"`
	UsernameField string   `json:"username_field,omitempty"`
	PasswordField string   `json:"password_field,omitempty"`
	ReturnField   string   `json:"return_field,omitempty"`
}

var (
	bridgePathPart = regexp.MustCompile(`^[a-zA-Z0-9_-][a-zA-Z0-9._~-]{0,63}$`)
	bridgeField    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{0,39}$`)
)

func (b FortiAPBridge) UserField() string {
	if b.UsernameField == "" {
		return "username"
	}
	return b.UsernameField
}

func (b FortiAPBridge) PassField() string {
	if b.PasswordField == "" {
		return "password"
	}
	return b.PasswordField
}

func (b FortiAPBridge) Validate() error {
	if b.FGTAuth {
		if len(b.AccessPoints) != 0 || b.PostPath != "" || b.SessionField != "" || b.UsernameField != "" || b.PasswordField != "" || b.ReturnField != "" {
			return errors.New("标准 FortiAP 回传使用固定的 /fgtauth 路径与字段，请移除路径会话参数")
		}
		return nil
	}
	if len(b.AccessPoints) == 0 || len(b.AccessPoints) > 256 {
		return errors.New("请登记 1 至 256 组 FortiAP 跳转参数")
	}
	seen := make(map[string]bool)
	for _, raw := range b.AccessPoints {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil || !ap.Addr().Is4() || !ValidHost(ap.Addr().String()) || ap.Port() == 0 ||
			ap.String() != raw || seen[raw] {
			return errors.New("请填写不重复的 ap_ip 和 ap_port 组合，例如 192.0.2.4:2066")
		}
		seen[raw] = true
	}
	if b.CheckOnly {
		if b.PostPath != "" || b.SessionField != "" || b.UsernameField != "" || b.PasswordField != "" || b.ReturnField != "" {
			return errors.New("仅检查跳转时请移除表单配置")
		}
		return nil
	}
	if !strings.HasPrefix(b.PostPath, "/") || len(b.PostPath) > 160 {
		return errors.New("请填写设备接收表单的绝对路径")
	}
	// Only one literal session slot, either a complete final path segment
	// or a form field. Never expand a URL, hostname, or arbitrary template.
	path, inPath := strings.CutSuffix(b.PostPath, "/{session}")
	if inPath == (b.SessionField != "") {
		return errors.New("请使用一个会话字段，或将 /{session} 放在回传路径末尾")
	}
	if path != "" && !(path == "/" && !inPath) {
		for _, part := range strings.Split(strings.TrimPrefix(path, "/"), "/") {
			if !bridgePathPart.MatchString(part) {
				return errors.New("回传路径不能含域名、查询参数或相对路径")
			}
		}
	}
	fields := make(map[string]bool)
	for _, k := range []string{b.UserField(), b.PassField(), b.SessionField, b.ReturnField} {
		if k == "" {
			continue
		}
		key := strings.ToLower(k)
		if !bridgeField.MatchString(k) || fields[key] {
			return errors.New("设备表单字段名称无效或重复")
		}
		fields[key] = true
	}
	return nil
}
