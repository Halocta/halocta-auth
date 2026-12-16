package model

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

// DHCPOption stores the operator's typed value alongside its DHCPv4 option code.
type DHCPOption struct {
	Code  int    `json:"code"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type DHCPWireOption struct {
	Code int
	Data []byte
}

// WireOptions validates the per-subnet options and produces their DHCPv4 wire
// values. Both the management API and the node use the same validation.
func (n DHCPNetwork) WireOptions() ([]DHCPWireOption, error) {
	if len(n.Options) == 0 {
		return nil, nil
	}
	if n.Mode != "server" && !(n.Mode == "disabled" && (n.PausedMode == "" || n.PausedMode == "server")) {
		return nil, errors.New("仅地址服务可以配置 DHCP 选项")
	}
	var seen [256]bool
	var wire []DHCPWireOption
	for _, o := range n.Options {
		if o.Code < 1 || o.Code > 254 {
			return nil, errors.New("DHCP 选项编号须在 1 至 254 之间")
		}
		switch o.Code {
		case 1, 3, 6, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 61, 82:
			return nil, fmt.Errorf("DHCP Option %d 由基础设置或 DHCP 协议管理", o.Code)
		}
		if seen[o.Code] {
			return nil, fmt.Errorf("DHCP Option %d 重复", o.Code)
		}
		seen[o.Code] = true
		data, err := o.encode()
		if err != nil {
			return nil, fmt.Errorf("DHCP Option %d: %w", o.Code, err)
		}
		if len(data) == 0 || len(data) > 255 {
			return nil, fmt.Errorf("DHCP Option %d 编码后的长度须为 1 至 255 字节", o.Code)
		}
		if err := validateStandardOptionBytes(o.Code, data); err != nil {
			return nil, fmt.Errorf("DHCP Option %d: %w", o.Code, err)
		}
		wire = append(wire, DHCPWireOption{Code: o.Code, Data: data})
	}
	return wire, nil
}

var presetOptionTypes = map[int]string{
	15: "string", 42: "ipv4-address-list", 43: "hex",
	66: "string", 67: "string", 150: "ipv4-address-list",
}

// DHCPv4's standard fixed-width options retain their wire format even if a
// custom row is entered as raw hex or with a different numeric representation.
func validateStandardOptionBytes(code int, data []byte) error {
	var width int
	var list bool
	switch code {
	case 19, 20, 27, 29, 30, 31, 34, 36, 39:
		if len(data) != 1 || data[0] > 1 {
			return errors.New("布尔选项须编码为 00 或 01")
		}
	case 23, 37, 46, 116, 156, 157:
		width = 1
	case 13, 22, 26:
		width = 2
	case 2, 16, 24, 28, 32, 35, 38, 91, 108, 118, 152, 153, 154, 155:
		width = 4
	case 25, 93, 117:
		width, list = 2, true
	case 4, 5, 7, 8, 9, 10, 11, 41, 42, 44, 45, 48, 49, 65, 68, 69, 70, 71, 72,
		73, 74, 75, 76, 85, 89, 92, 112, 136, 138, 150:
		width, list = 4, true
	case 21, 33:
		width, list = 8, true // pairs of IPv4 addresses
	}
	if width != 0 {
		if list && len(data)%width != 0 {
			return fmt.Errorf("选项长度必须是 %d 字节的倍数", width)
		}
		if !list && len(data) != width {
			return fmt.Errorf("选项长度必须是 %d 字节", width)
		}
	}
	return nil
}

func (o DHCPOption) encode() ([]byte, error) {
	if expected := presetOptionTypes[o.Code]; expected != "" && o.Type != expected {
		return nil, fmt.Errorf("选项类型须为 %s", expected)
	}
	value := strings.TrimSpace(o.Value)
	switch o.Type {
	case "string":
		if value == "" || !dhcpText(o.Value, 255) {
			return nil, errors.New("请填写最多 255 字节的可打印文本")
		}
		if o.Code == 15 {
			domain := strings.TrimSuffix(o.Value, ".")
			if len(domain) > 253 {
				return nil, errors.New("域名长度超过 253 字节")
			}
			for _, label := range strings.Split(domain, ".") {
				if !dnsLabel.MatchString(label) {
					return nil, errors.New("请填写有效的单个 DNS 域名")
				}
			}
		}
		return []byte(o.Value), nil
	case "ipv4-address", "ipv4-address-list":
		addresses := strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == '，' || unicode.IsSpace(r)
		})
		if len(addresses) == 0 || len(addresses) > 63 || (o.Type == "ipv4-address" && len(addresses) != 1) {
			return nil, errors.New("请填写与类型匹配的 IPv4 地址，列表最多支持 63 项")
		}
		seen := make(map[netip.Addr]bool, len(addresses))
		data := make([]byte, 0, 4*len(addresses))
		for _, addr := range addresses {
			ip, err := netip.ParseAddr(addr)
			if err != nil || !ip.Is4() || seen[ip] {
				return nil, errors.New("IPv4 地址无效或重复")
			}
			if o.Code == 42 || o.Code == 150 {
				if _, valid := DHCPIPv4(addr); !valid {
					return nil, errors.New("请填写有效的单播 IPv4 服务器地址")
				}
			}
			seen[ip] = true
			data = append(data, ip.AsSlice()...)
		}
		return data, nil
	case "uint8", "uint16", "uint32":
		bits := map[string]int{"uint8": 8, "uint16": 16, "uint32": 32}[o.Type]
		number, err := strconv.ParseUint(value, 10, bits)
		if err != nil {
			return nil, fmt.Errorf("请填写有效的 %d 位无符号十进制整数", bits)
		}
		var data [4]byte
		binary.BigEndian.PutUint32(data[:], uint32(number))
		return data[len(data)-bits/8:], nil
	case "hex":
		value = strings.TrimPrefix(strings.TrimPrefix(value, "0x"), "0X")
		octets := strings.Fields(value)
		if strings.Contains(value, ":") {
			octets = strings.Split(value, ":")
		}
		if len(octets) > 255 {
			return nil, errors.New("最多支持 255 个十六进制字节")
		}
		if len(octets) > 1 {
			for i := range octets {
				octets[i] = strings.TrimSpace(octets[i])
				if len(octets[i]) != 2 {
					return nil, errors.New("每个十六进制字节需要两位字符")
				}
			}
			value = strings.Join(octets, "")
		}
		if len(value) > 510 {
			return nil, errors.New("最多支持 255 个十六进制字节")
		}
		data, err := hex.DecodeString(value)
		if err != nil {
			return nil, errors.New("请填写完整的十六进制字节")
		}
		return data, nil
	default:
		return nil, errors.New("不支持的 DHCP 选项类型")
	}
}
