package model

import (
	"errors"
	"net/netip"
	"strings"
)

// AccountingTarget is distributed only to RADIUS nodes of its configured site.
type AccountingTarget struct {
	ID      string   `json:"id,omitempty"`
	Name    string   `json:"name"`
	Kind    string   `json:"kind"`
	Address string   `json:"address"`
	Port    int      `json:"port"`
	Secret  string   `json:"secret,omitempty"`
	Enabled bool     `json:"enabled"`
	Groups  []string `json:"groups,omitempty"`
}

func (t AccountingTarget) Validate() error {
	ip, err := netip.ParseAddr(t.Address)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || t.Port < 1 || t.Port > 65535 {
		return errors.New("目标需要有效的单播 IPv4 地址和 UDP 端口")
	}
	if t.Kind != "fortigate" && t.Kind != "sophos" && t.Kind != "radius" {
		return errors.New("未知的计费接收端类型")
	}
	if strings.TrimSpace(t.Name) == "" || len(t.Name) > 80 || strings.TrimSpace(t.Name) != t.Name {
		return errors.New("目标名称须为 1 至 80 字节")
	}
	if len(t.Secret) > 253 || strings.ContainsRune(t.Secret, 0) {
		return errors.New("共享密钥格式无效")
	}
	if len(t.Groups) > 64 || (t.Kind == "fortigate" && len(t.Groups) == 0) {
		return errors.New("FortiGate 需要至少一个匹配的 Class 组名，最多支持 64 个")
	}
	for _, g := range t.Groups {
		if g == "" || len(g) > 253 || strings.TrimSpace(g) != g || strings.ContainsAny(g, "\r\n\x00") {
			return errors.New("无效的 Class 组名")
		}
	}
	return nil
}

type AccountingForwardStatus struct {
	Pending  int    `json:"pending"`
	Sent     uint64 `json:"sent"`
	Skipped  uint64 `json:"skipped"`
	LastSkip string `json:"last_skip,omitempty"`
	Error    string `json:"error,omitempty"`
	LastAck  int64  `json:"last_ack,omitempty"`
}
