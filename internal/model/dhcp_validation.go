package model

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

var dhcpSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
var dhcpInterface = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$`)

// DHCPIPv4 accepts a single unicast IPv4 host address.
func DHCPIPv4(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(raw)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.As4()[0] == 0 || ip.As4()[0] >= 224 {
		return netip.Addr{}, false
	}
	return ip, true
}

func dhcpText(s string, size int) bool {
	return len(s) <= size && utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) < 0
}

func dhcpSubnetHost(p netip.Prefix, ip netip.Addr) bool {
	return p.IsValid() && p.Contains(ip) && ip != p.Addr() && p.Contains(ip.Next())
}

func validateDHCPNetwork(n DHCPNetwork) error {
	if !dhcpSlug.MatchString(n.ID) || strings.TrimSpace(n.Name) == "" || !dhcpText(n.Name, 128) {
		return errors.New("请填写网络名称和有效的网络标识")
	}
	if !slices.Contains([]string{"disabled", "server", "relay", "mirror"}, n.Mode) {
		return errors.New("未知 DHCP 模式")
	}
	active := n.Mode != "disabled"
	if n.PausedMode != "" && (active || !slices.Contains([]string{"server", "relay", "mirror"}, n.PausedMode)) {
		return errors.New("仅停用的网络可保留原工作模式，须为地址服务、中继或镜像")
	}
	if n.HAKey != "" {
		return errors.New("HA 凭据由系统生成")
	}
	if _, err := n.WireOptions(); err != nil {
		return err
	}
	if (active || n.Interface != "") && !dhcpInterface.MatchString(n.Interface) {
		return errors.New("请填写有效的 Linux 接口名（最多 15 字符）")
	}
	if n.StandbyInterface != "" && (n.StandbyNode == "" || !dhcpInterface.MatchString(n.StandbyInterface)) {
		return errors.New("请为备用节点选择有效的 Linux 接口")
	}
	if (active || n.PrimaryNode != "") && !dhcpSlug.MatchString(n.PrimaryNode) {
		return errors.New("请选择主节点")
	}
	if n.StandbyNode != "" && (!dhcpSlug.MatchString(n.StandbyNode) || n.StandbyNode == n.PrimaryNode) {
		return errors.New("备用节点必须与主节点不同")
	}
	if n.VLAN < 0 || n.VLAN > 4094 {
		return errors.New("VLAN 必须在 0 至 4094 之间")
	}
	var prefix netip.Prefix
	if active || n.CIDR != "" {
		p, err := netip.ParsePrefix(n.CIDR)
		_, valid := DHCPIPv4(p.Addr().String())
		if err != nil || !valid || p.Bits() < 1 || p.Bits() > 30 || p != p.Masked() {
			return errors.New("请填写有效的 IPv4 网络地址与前缀（/1 至 /30）")
		}
		prefix = p
	}
	for _, v := range []string{n.PrimaryIP, n.StandbyIP, n.PoolStart, n.PoolEnd, n.Gateway} {
		if _, ok := DHCPIPv4(v); v != "" && !ok {
			return fmt.Errorf("无效的 IPv4 地址 %q", v)
		}
	}
	for _, ips := range [][]string{n.DNS, n.RelayIPs, n.NASIPs} {
		if len(ips) > 64 {
			return errors.New("地址列表最多支持 64 项")
		}
		seen := make(map[string]bool, len(ips))
		for _, raw := range ips {
			if _, ok := DHCPIPv4(raw); !ok || seen[raw] {
				return errors.New("地址列表包含无效或重复的 IPv4 地址")
			}
			seen[raw] = true
		}
	}
	if len(n.DNS) > 8 {
		return errors.New("最多支持 8 个 DNS 地址")
	}
	if n.Mode == "relay" && len(n.RelayIPs) == 0 {
		return errors.New("请选择可信中继 IPv4 地址")
	}
	if n.Mode == "relay" || (n.Mode == "server" && n.StandbyNode != "") {
		if n.PrimaryIP == "" || (n.StandbyNode != "" && n.StandbyIP == "") {
			return errors.New("请填写分配节点的监听 IPv4 地址")
		}
	}
	if n.PrimaryIP != "" && n.PrimaryIP == n.StandbyIP {
		return errors.New("两台节点必须使用不同的监听地址")
	}
	if n.Mode == "server" && (n.PoolStart == "" || n.PoolEnd == "" || n.LeaseSeconds == 0) {
		return errors.New("地址服务需要起止地址和租期")
	}
	if n.LeaseSeconds != 0 && (n.LeaseSeconds < 60 || n.LeaseSeconds > 2592000) {
		return errors.New("租期必须在 60 秒至 30 天之间")
	}
	start, _ := netip.ParseAddr(n.PoolStart)
	end, _ := netip.ParseAddr(n.PoolEnd)
	if start.IsValid() != end.IsValid() || (start.IsValid() && (!dhcpSubnetHost(prefix, start) || !dhcpSubnetHost(prefix, end) || start.Compare(end) > 0)) {
		return errors.New("地址池须在子网可用地址范围内，起始地址不能大于结束地址")
	}
	if gateway, _ := netip.ParseAddr(n.Gateway); gateway.IsValid() && !dhcpSubnetHost(prefix, gateway) {
		return errors.New("网关须在子网可用地址范围内")
	}
	reserved := append([]string{n.Gateway, n.PrimaryIP, n.StandbyIP}, n.RelayIPs...)
	for _, raw := range append(reserved, n.DNS...) {
		ip, ok := DHCPIPv4(raw)
		if ok && start.IsValid() && start.Compare(ip) <= 0 && end.Compare(ip) >= 0 {
			return errors.New("网关、节点、中继或 DNS 地址落入地址池")
		}
	}
	return nil
}

func overlapIPs(a, b []string) bool {
	for _, ip := range a {
		if slices.Contains(b, ip) {
			return true
		}
	}
	return false
}

func checkDHCPConflict(a, b DHCPNetwork) error {
	if a.ID == b.ID {
		return errors.New("网络标识重复")
	}
	if a.Mode == "disabled" || b.Mode == "disabled" {
		return nil
	}
	pa, _ := netip.ParsePrefix(a.CIDR)
	pb, _ := netip.ParsePrefix(b.CIDR)
	if a.Mode == "server" && b.Mode == "server" && pa.Overlaps(pb) {
		return errors.New("同一站点的地址服务子网重叠")
	}
	sharedNode, sharedInterface := false, false
	for _, id := range []string{a.PrimaryNode, a.StandbyNode} {
		if iface := b.InterfaceForNode(id); iface != "" {
			sharedNode = true
			sharedInterface = sharedInterface || a.InterfaceForNode(id) == iface
		}
	}
	if !sharedNode {
		return nil
	}
	if (a.Mode == "server" && b.Mode == "relay") || (b.Mode == "server" && a.Mode == "relay") {
		return errors.New("同一节点的地址服务和中继副本监听端口冲突")
	}
	if a.Mode == "server" && b.Mode == "server" {
		if a.PrimaryNode != b.PrimaryNode || a.StandbyNode != b.StandbyNode ||
			(a.StandbyNode != "" && (a.PrimaryIP != b.PrimaryIP || a.StandbyIP != b.StandbyIP)) {
			return errors.New("一个地址服务实例必须使用相同的主备节点与 HA 地址")
		}
		if sharedInterface && len(a.RelayIPs) == 0 && len(b.RelayIPs) == 0 {
			return errors.New("同一节点的地址服务必须使用独立的直连接口或中继地址")
		}
	}
	if a.Mode == "relay" && b.Mode == "relay" && pa.Overlaps(pb) && overlapIPs(a.RelayIPs, b.RelayIPs) {
		return errors.New("同一节点的中继来源地址不能重复")
	}
	if sharedInterface && a.VLAN == b.VLAN && a.Mode != "relay" && b.Mode != "relay" &&
		((len(a.RelayIPs) == 0 && len(b.RelayIPs) == 0) || (pa.Overlaps(pb) && (len(a.RelayIPs) == 0 || len(b.RelayIPs) == 0 || overlapIPs(a.RelayIPs, b.RelayIPs)))) {
		return errors.New("同一节点的接口、VLAN 与采集范围重叠")
	}
	return nil
}

// Validate checks the entire desired site atomically, including conflicts
// between networks sharing a DHCP server, capture interface, or relay socket.
func (c DHCPConfig) Validate() error {
	if c.Revision < 0 || c.Networks == nil || len(c.Networks) > 128 {
		return errors.New("配置须包含有效的版本与网络列表，最多支持 128 个网络")
	}
	for i, n := range c.Networks {
		if err := validateDHCPNetwork(n); err != nil {
			return fmt.Errorf("%s: %w", n.ID, err)
		}
		for _, prev := range c.Networks[:i] {
			if err := checkDHCPConflict(n, prev); err != nil {
				return fmt.Errorf("%s / %s: %w", prev.ID, n.ID, err)
			}
		}
	}
	return nil
}
