package model

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image/png"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/go-ldap/ldap/v3"
)

// SSOApplication is the registration visible to a management administrator.
type SSOApplication struct {
	// Omitted on older registrations. An explicit false keeps the strict limit.
	AllowLongRelayPath *bool             `json:"saml_allow_long_relay_path,omitempty"`
	UsernameAttribute  string            `json:"saml_username_attribute,omitempty"`
	ManualSP           *ManualSPSettings `json:"manual_sp,omitempty"`
	Protocol           string            `json:"protocol,omitempty"`
	Metadata           string            `json:"metadata_xml,omitempty"`
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Launch             string            `json:"launch_url"`
	Redirects          []string          `json:"redirect_uris"`
	Sources            []string          `json:"sources"`
	Groups             []string          `json:"groups"`
	ADGroups           []ADGroupRef      `json:"ad_groups,omitempty"`
	Icon               string            `json:"icon,omitempty"`
	Enabled            bool              `json:"enabled"`
}

var ssoIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

func secureSSOURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 2048 && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(raw, "#*\\\r\n\t ")
}

// SSOIssuerForDomain builds the protocol issuer from an administrator's public
// hostname or HTTPS origin. The stored issuer remains compatible with existing clients.
func SSOIssuerForDomain(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || !secureSSOURL(raw) || u.RawQuery != "" || u.ForceQuery || (u.EscapedPath() != "" && u.EscapedPath() != "/") || strings.HasSuffix(u.Host, ":") {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	addr, ipErr := netip.ParseAddr(host)
	if ipErr == nil {
		if addr.Zone() != "" || (addr.Is6() != strings.HasPrefix(u.Host, "[")) {
			return "", false
		}
		host = addr.String()
		if addr.Is6() {
			host = "[" + host + "]"
		}
	} else {
		if len(host) > 253 || strings.ContainsAny(u.Host, "[]") {
			return "", false
		}
		for _, label := range strings.Split(host, ".") {
			if !ssoDNSLabel.MatchString(label) {
				return "", false
			}
		}
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return "", false
		}
		if n != 443 {
			host += ":" + strconv.FormatUint(n, 10)
		}
	}
	return "https://" + host + "/employee/oidc", true
}

var ssoDNSLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidSSOIssuer(raw string) bool {
	u, err := url.Parse(raw)
	return secureSSOURL(raw) && err == nil && u.EscapedPath() == "/employee/oidc" && !u.ForceQuery && u.RawQuery == ""
}
func validApplicationIcon(raw string) bool {
	if raw == "" {
		return true
	}
	enc, ok := strings.CutPrefix(raw, "data:image/png;base64,")
	if !ok || len(enc) > 64*1024 {
		return false
	}
	data, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return false
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width > 128 || cfg.Height > 128 {
		return false
	}
	_, err = png.Decode(bytes.NewReader(data))
	return err == nil
}
func (a SSOApplication) Validate() error {
	if !validApplicationIcon(a.Icon) {
		return errors.New("应用图标必须为不超过 128 × 128 的 PNG 图像")
	}

	if !ssoIDPattern.MatchString(a.ID) || a.ID == "." || a.ID == ".." {
		return errors.New("应用标识限 1–100 位字母、数字、点、下划线或连字符")
	}
	if strings.TrimSpace(a.Name) == "" || len(a.Name) > 240 {
		return errors.New("请填写有效的应用名称")
	}
	if (a.Protocol != "saml" || a.Launch != "") && !secureSSOURL(a.Launch) {
		return errors.New("应用入口必须是完整的 HTTPS 地址")
	}
	if a.AllowLongRelayPath != nil && a.Protocol != "saml" {
		return errors.New("长返回路径仅适用于 SAML 应用")
	}
	if name := a.UsernameAttribute; name != "" {
		if a.Protocol != "saml" {
			return errors.New("用户名断言属性仅适用于 SAML 应用")
		}
		if len(name) > 256 || strings.IndexFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return errors.New("用户名属性名不能包含空白或控制字符，最大长度为 256 字节")
		}
		if name == "urn:oid:1.3.6.1.4.1.5923.1.1.1.1" {
			return errors.New("该属性名已用于用户组，请为用户名选择其他名称")
		}
	}
	if a.Protocol == "saml" {
		if a.Enabled || a.Metadata != "" {
			if _, e := ParseSAMLMetadata(a.Metadata, false); e != nil {
				return e
			}
		}
	} else if a.Protocol != "" && a.Protocol != "oidc" {
		return errors.New("未知的应用协议")
	} else if len(a.Redirects) == 0 || len(a.Redirects) > 32 {
		return errors.New("请填写 1–32 个回调地址")
	}
	for _, u := range a.Redirects {
		if !secureSSOURL(u) {
			return errors.New("回调地址必须是完整的 HTTPS 地址，不支持通配符或片段")
		}
	}
	if len(a.ADGroups) > 128 {
		return errors.New("最多可选择 128 个 AD 组")
	}
	for _, group := range a.ADGroups {
		dn, err := ldap.ParseDN(group.DN)
		if group.Source == "" || group.Source == "local" || strings.TrimSpace(group.Source) != group.Source || len(group.Source) > 512 || len(group.DN) > 4096 || err != nil || len(dn.RDNs) == 0 || len(dn.RDNs[0].Attributes) != 1 || !strings.EqualFold(dn.RDNs[0].Attributes[0].Type, "cn") {
			return errors.New("请选择有效的 AD 身份源和组")
		}
		if len(a.Sources) > 0 && !slices.Contains(a.Sources, group.Source) {
			return errors.New("所选 AD 组的身份源必须在应用允许的身份源内")
		}
	}
	for _, list := range [][]string{a.Groups, a.Sources} {
		if len(list) > 128 {
			return errors.New("访问范围条目过多")
		}
		for _, v := range list {
			if v == "" || strings.TrimSpace(v) != v || len(v) > 512 {
				return errors.New("访问范围包含无效条目")
			}
		}
	}
	return nil
}
