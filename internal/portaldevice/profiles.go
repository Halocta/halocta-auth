// Package portaldevice describes controller-hosted sign-in and the limited
// set of vendor HTTPS form protocols implemented by the public ingress.
package portaldevice

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"halocta/internal/model"
)

type Profile struct {
	Vendor     string `json:"vendor"`
	Name       string `json:"name"`
	Path       string `json:"path,omitempty"`
	Local      string `json:"local"`
	LocalEN    string `json:"local_en"`
	External   string `json:"external,omitempty"`
	ExternalEN string `json:"external_en,omitempty"`
	Bridge     string `json:"bridge,omitempty"`
	BridgeEN   string `json:"bridge_en,omitempty"`
	PagePack   bool   `json:"page_pack,omitempty"`
}

// These are product families, not a claim about every firmware release.
var Profiles = []Profile{
	{Vendor: "fortinet", Name: "FortiGate", Path: "/fgtauth",
		Local:      "在访客 VDOM 的 User & Authentication → RADIUS Servers 中沿用已有的 Halocta 配置，首次接入才需新增。将其关联到访客组。在 Network → Interfaces 打开访客接口的 Captive Portal，选择 Local 和 Restricted to Groups，指定访客组并核对出网策略。",
		LocalEN:    "In the guest VDOM, reuse the Halocta entry under User & Authentication → RADIUS Servers. Create it only if missing. Link it to the guest group. In Network → Interfaces, enable Captive Portal on the guest interface, select Local and Restricted to Groups, choose the guest group and verify the egress policy.",
		External:   "在 FortiGate 访客接口选择 External。跳转须带 magic，设备登录地址须匹配 post 中的 HTTPS 主机和端口。若跳转携带 ap_ip、ap_port 和路径中的会话标识，请选择 FortiAP 桥接。",
		ExternalEN: "Select External on the guest interface. Match the HTTPS origin to post and check for magic. For a session in the path with ap_ip and ap_port, choose FortiAP bridge.",
		Bridge:     "在 FortiAP 测试 SSID 选择 Bridge 和 External Authentication，指定 RADIUS 对象和设备跳转地址。若设备传入 magic 和 post，请用标准回传，核对 post 的 HTTPS 主机、端口和证书。",
		BridgeEN:   "Select Bridge and External Authentication on the FortiAP test SSID. Set the RADIUS object and redirect URL. For magic and post, choose standard submission and verify the HTTPS host, port and certificate."},
	{Vendor: "cisco", Name: "Cisco WLC · AireOS", Path: "/login.html",
		Local:      "访客 WLAN 开启 Web Policy / Authentication，使用控制器本地登录页，AAA Servers 选择访客 RADIUS 服务。使用 Cisco CWA 时请前往「网关与认证方式」。",
		LocalEN:    "Enable Web Policy / Authentication on the guest WLAN, use the local page and assign the guest RADIUS server in AAA Servers. For CWA use Gateways and sign-in.",
		External:   "使用 External Web Authentication（LWA），将跳转地址填入 External Webauth URL，选择访客 RADIUS 服务。设备地址填写 switch_url 的 HTTPS 主机和端口。Cisco CWA 另行设置。",
		ExternalEN: "Use external LWA, set External Webauth URL and assign the guest RADIUS server. Enter the HTTPS origin of switch_url. Cisco CWA uses separate settings."},
	{Vendor: "aruba", Name: "Aruba Instant", Path: "/swarm.cgi",
		Local:      "在访客 SSID 选择内置 Captive Portal 和账号认证，Authentication server 选择 RADIUS，确认登录后的访客角色与访问规则。",
		LocalEN:    "Use an internal authenticated captive portal on the guest SSID, select the RADIUS server and verify the post-login guest role.",
		External:   "在访客 SSID 选择 External Captive Portal 和 RADIUS Authentication，启用 HTTPS。按跳转地址拆分 Server、Port 和 URL。设备地址填写与 Instant 登录证书匹配的域名。",
		ExternalEN: "Use External Captive Portal with RADIUS Authentication and HTTPS. Split the redirect URL into Server, Port and URL. Use the Instant login certificate hostname as the device origin."},
	{Vendor: "unifi", Name: "UniFi Network",
		Local:   "为访客 Wi-Fi 或 VLAN 开启 Hotspot。在 Hotspot → Landing Page → Authentication Methods 选 RADIUS，关联访客 RADIUS Profile。确认实际发送请求的源 IP。External Portal Server 使用独立的 Network API。",
		LocalEN: "Enable Hotspot on the guest WiFi or VLAN. Select RADIUS under Hotspot → Landing Page → Authentication Methods and assign a RADIUS profile. Check the sender IP. External Portal Server uses a separate Network API."},
	{Vendor: "huawei", Name: "华为 Huawei WLAN",
		Local:   "配置 RADIUS 服务器模板、AAA 认证方案和访客域。在支持内置 Portal 的 AC 上启用 HTTPS 本地页面，将 Portal 和认证模板绑定到访客 VAP。不要选择外置 Portal 协议服务器。",
		LocalEN: "Configure the RADIUS server template, AAA scheme and guest domain. Enable the AC's built-in HTTPS portal and bind the portal and authentication profiles to the guest VAP. Do not select an external Portal protocol server."},
	{Vendor: "h3c", Name: "H3C Comware 7", PagePack: true,
		Local:   "为访客域配置 RADIUS 方案，启用本地 HTTPS Portal Web 服务器，绑定访客服务模板。支持自定义页面的设备可导入随附的 halocta.zip 作为 default-logon-page，保留原页面以便回退。",
		LocalEN: "Configure a RADIUS scheme for the guest domain, enable a local HTTPS Portal Web server and bind the guest service template. On supported firmware select the included halocta.zip as default-logon-page. Keep the previous page for rollback."},
	{Vendor: "ruijie", Name: "锐捷 Ruijie RG-WS",
		Local:   "在 AC 设置访客 RADIUS 服务器组和 AAA Web 认证方法列表。在访客 WLAN 安全配置中启用内置 Web 认证（iPortal），关联认证列表和访客授权策略。",
		LocalEN: "On the AC create a RADIUS server group and AAA Web authentication method list. Enable built-in Web authentication (iPortal) on the guest WLAN and bind the method list and guest policy."},
}

func Lookup(vendor string) (Profile, bool) {
	for _, p := range Profiles {
		if p.Vendor == vendor {
			return p, true
		}
	}
	return Profile{}, false
}

func NormalizeVendor(v string) string {
	v = strings.ToLower(v)
	switch v {
	case "fortigate":
		return "fortinet"
	case "cisco-wlc":
		return "cisco"
	case "ubiquiti":
		return "unifi"
	case "aruba-instant":
		return "aruba"
	}
	return v
}

var label = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// A form-action CSP source must be a single literal host, never an expression.
// Reject the alternate encodings of IPv4 that browsers would silently rewrite.
func ValidHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			_, ok := model.DHCPIPv4(host)
			return ok
		}
		return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.Is4In6()
	}
	if len(host) > 253 {
		return false
	}
	parts := strings.Split(host, ".")
	for _, part := range parts {
		if !label.MatchString(part) {
			return false
		}
	}
	last := parts[len(parts)-1]
	if strings.Trim(last, "0123456789") == "" || strings.HasPrefix(strings.ToLower(last), "0x") {
		return false
	}
	return !strings.EqualFold(host, "localhost")
}

func HTTPSOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if !model.ValidPortalOrigin(raw) || err != nil || !strings.HasPrefix(raw, "https://") ||
		!ValidHost(u.Hostname()) || strings.HasSuffix(raw, ":") || strings.Contains(raw, "%") ||
		strings.HasPrefix(u.Host, "[") != strings.Contains(u.Hostname(), ":") {
		return nil, errors.New("请输入 HTTPS 域名或 IP 和端口，不含路径、参数或凭据")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
			return nil, errors.New("HTTPS 端口无效")
		}
	}
	return u, nil
}
