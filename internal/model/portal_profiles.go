package model

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var portalSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// Slugs and opaque session tickets share the /portal/ path. Reserve the
// ticket length and the dedicated service endpoints.
func ValidPortalSlug(s string) bool {
	return len(s) != 32 && portalSlug.MatchString(s) && !slices.Contains([]string{"teams", "callback", "sponsors", "device", "api", "network"}, s)
}

// NormalizePortalOrigin validates the dedicated HTTPS origins used for
// portal redirects and virtual hosts. A shared listener may still use an IP.
func NormalizePortalOrigin(raw string) (string, bool) {
	if !ValidPortalOrigin(raw) || strings.TrimSpace(raw) != raw {
		return "", false
	}
	origin, ok := NormalizeSystemOrigin(raw)
	if !ok {
		return "", false
	}
	u, _ := url.Parse(origin)
	host := u.Hostname()
	if _, err := netip.ParseAddr(host); err == nil || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "", false
	}
	return origin, true
}

func (p PortalSettings) OriginOr(shared string) string {
	if p.PortalOrigin != "" {
		return p.PortalOrigin
	}
	return shared
}

// The top-level settings remain the default portal for existing installations.
// Only the top level owns the network listeners and CWA ACLs.
func (p PortalSettings) WithNetwork(root PortalSettings) PortalSettings {
	p.Enabled, p.DeviceGroup = root.Enabled, root.DeviceGroup
	p.PreauthACL, p.RedirectACL = root.PreauthACL, root.RedirectACL
	p.GatewayEnabled, p.GatewayGroup, p.GatewayDevices = root.GatewayEnabled, root.GatewayGroup, root.GatewayDevices
	return p
}

func (p PortalSettings) Path() string {
	if p.PortalPath == "" {
		return "default"
	}
	return p.PortalPath
}

// Resolve from the authenticated NAS and SSID only. A URL cannot select
// a less restrictive workflow. An exact SSID precedes the device default.
func (p *PortalSettings) ForNetwork(device, ssid, ip string) *PortalSettings {
	if p == nil {
		return nil
	}
	fallback := p
	address, _ := netip.ParseAddr(ip)
	best := -1
	for i := range p.Portals {
		profile := &p.Portals[i]
		if len(profile.SourceNetworks) > 0 {
			if !address.IsValid() || (len(profile.PortalDevices) > 0 && !slices.Contains(profile.PortalDevices, device)) {
				continue
			}
			for _, cidr := range profile.SourceNetworks {
				prefix, err := netip.ParsePrefix(cidr)
				if err == nil && prefix.Bits() > best && prefix.Contains(address) {
					best, fallback = prefix.Bits(), profile
				}
			}
			continue
		}
		if !slices.Contains(profile.PortalDevices, device) || best >= 0 {
			continue
		}
		if profile.PortalSSID == "" {
			fallback = profile
		} else if profile.PortalSSID == ssid {
			return profile
		}
	}
	return fallback
}

func (p *PortalSettings) ByPath(path string) *PortalSettings {
	if p == nil {
		return nil
	}
	if p.Path() == path {
		return p
	}
	for i := range p.Portals {
		if p.Portals[i].Path() == path {
			return &p.Portals[i]
		}
	}
	return nil
}

func (p PortalSettings) AnyPortal(match func(PortalSettings) bool) bool {
	return match(p) || slices.ContainsFunc(p.Portals, match)
}

var portalFlowNames = []string{"guest", "pass", "byod", "signup", "password", "email", "enterprise"}

type PortalFlowIcons map[string]string

func (icons PortalFlowIcons) Validate() error {
	for key, icon := range icons {
		if !slices.Contains(portalFlowNames, key) || !slices.Contains([]string{"person", "user-plus", "phone", "mail", "lock"}, icon) {
			return errors.New("请为工作流选择内置图标")
		}
	}
	return nil
}

func (p PortalSettings) Validate() error {
	return p.validateProfiles(true)
}

// ValidateSnapshot keeps older configurations loadable. An obsolete
// reviewer assignment is excluded at runtime, without stopping other flows
// or leaving an older snapshot active after an account change.
func (p PortalSettings) ValidateSnapshot() error {
	return p.validateProfiles(false)
}

func (p PortalSettings) validateProfiles(writing bool) error {
	if len(p.SourceNetworks) > 0 || len(p.PortalDevices) != 0 || p.PortalSSID != "" {
		return errors.New("默认门户用于未单独分配的网络，无需指定设备或 SSID")
	}
	paths, names, origins := map[string]bool{}, map[string]bool{}, map[string]bool{}
	scopes := map[string]bool{}
	network := map[[2]string]bool{}
	prefixes := make(map[netip.Prefix]bool)
	guestGroups := p.guestGroups()
	valid := func(s string, max int) bool {
		return strings.TrimSpace(s) == s && utf8.RuneCountInString(s) <= max && strings.IndexFunc(s, unicode.IsControl) < 0
	}
	check := func(v PortalSettings, root bool) error {
		if v.AppScope != "" {
			if root || !ValidPortalAppScope(v.AppScope) || scopes[v.AppScope] {
				return errors.New("门户应用标识无效或重复，请刷新后重试")
			}
			scopes[v.AppScope] = true
		}
		if len(v.Description) > 2000 || len(v.Terms) > 8192 || v.RateLimit < 0 || v.RateLimit > 1000 {
			return errors.New("请检查门户说明、条款和提交频率限制")
		}
		if v.RedirectAfter != "" {
			u, err := url.Parse(v.RedirectAfter)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.ContainsAny(v.RedirectAfter, "\\\r\n") || len(v.RedirectAfter) > 1024 {
				return errors.New("请填写有效的 HTTPS 认证后跳转地址")
			}
		}
		if err := v.FlowIcons.Validate(); err != nil {
			return err
		}
		if v.DefaultFlow != "" && !slices.Contains(portalFlowNames, v.DefaultFlow) {
			return errors.New("默认工作流无效")
		}
		for i, flow := range v.FlowOrder {
			if !slices.Contains(portalFlowNames, flow) || slices.Contains(v.FlowOrder[:i], flow) {
				return errors.New("工作流顺序不能重复或包含未知方式")
			}
		}
		for flow, name := range v.FlowLabels {
			if !slices.Contains(portalFlowNames, flow) || !valid(name, 40) {
				return errors.New("请检查工作流名称")
			}
		}
		for _, domain := range v.BlockedDomains {
			if !portalDomain.MatchString(domain) {
				return errors.New("请检查禁用邮箱域名")
			}
		}
		for _, cidr := range v.SourceNetworks {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil || !prefix.Addr().Is4() || prefix.Masked() != prefix || prefixes[prefix] || v.PortalSSID != "" {
				return errors.New("访客来源网段须为唯一的 IPv4 CIDR，不能与 SSID 同时使用")
			}
			prefixes[prefix] = true
		}
		if v.PortalLimit < 0 || v.PortalLimit > 1440 {
			return errors.New("门户每次连接时长不能超过 1440 分钟")
		}
		if v.Appearance != nil {
			if err := v.Appearance.Validate(); err != nil {
				return err
			}
		}
		if !valid(v.PortalName, 64) || (!root && v.PortalName == "") || names[strings.ToLower(v.PortalName)] {
			return errors.New("门户名称须唯一，最多 64 个字符")
		}
		names[strings.ToLower(v.PortalName)] = true
		if !ValidPortalSlug(v.Path()) || (!root && (v.PortalPath == "" || v.PortalPath == "default")) || paths[v.Path()] {
			return errors.New("请使用唯一的门户 URL 标识，避开保留名称和 32 位会话票据格式")
		}
		paths[v.Path()] = true
		if v.PortalOrigin != "" {
			origin, ok := NormalizePortalOrigin(v.PortalOrigin)
			if !ok || origin != v.PortalOrigin {
				return errors.New("请使用小写 HTTPS 域名，可指定端口，不含路径、参数或默认端口 443")
			}
			if origins[origin] {
				return errors.New("每个独立域名只能分配给一个门户")
			}
			origins[origin] = true
		}
		if !valid(v.AccessPolicy, 256) || !valid(v.PortalSSID, 32) || len(v.PortalSSID) > 32 {
			return errors.New("请检查访问规则名称和 SSID，SSID 最长 32 字节")
		}
		if v.PortalSSID != "" && len(v.PortalDevices) == 0 {
			return errors.New("按 SSID 分配门户时请先选择接入设备")
		}
		for _, name := range v.PortalDevices {
			key := [2]string{name, v.PortalSSID}
			if name == "" || !valid(name, 256) || (len(v.SourceNetworks) == 0 && network[key]) {
				return errors.New("设备和 SSID 的组合只能分配给一个门户，设备名称不能为空")
			}
			if len(v.SourceNetworks) == 0 {
				network[key] = true
			}
		}
		if writing && guestGroups[sponsorGroupName(v.SponsorGroup)] {
			return errors.New("员工审批组与访客授权组须不同")
		}
		return v.WithNetwork(p).validateMethods()
	}
	if err := check(p, true); err != nil {
		return err
	}
	for _, profile := range p.Portals {
		if len(profile.Portals) != 0 {
			return errors.New("门户不能嵌套")
		}
		if err := check(profile, false); err != nil {
			return fmt.Errorf("门户「%s」%w", profile.PortalName, err)
		}
	}
	return nil
}
