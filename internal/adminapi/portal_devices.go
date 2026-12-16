package adminapi

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
	"halocta/internal/portalingress"
	"halocta/internal/portalpage"
	"halocta/internal/snapshot"
)

type portalDevicePlan struct {
	ID          string `json:"id"`
	LoginOrigin string `json:"login_origin,omitempty"`
	LoginSlug   string `json:"login_slug,omitempty"`
	Device      string `json:"device"`
	NAS         string `json:"nas"`
	Vendor      string `json:"vendor"`
	Mode        string `json:"mode"`
	// Radius is a handover note only. The appliance chooses the actual server.
	Radius           string                      `json:"radius,omitempty"`
	ControllerOrigin string                      `json:"controller_origin,omitempty"`
	Bridge           *portaldevice.FortiAPBridge `json:"bridge,omitempty"`
}

func (s *Server) portalDeviceProfiles(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, map[string]any{"profiles": portaldevice.Profiles})
}

func addPortalDevices(plan portalPlan, cfg model.Config, inv *snapshot.Snapshot, files map[string][]byte, ingress *portalingress.Config, guide *strings.Builder) error {
	if len(plan.Devices) == 0 {
		return nil
	}
	if len(plan.Devices) > 64 {
		return errors.New("一次最多选择 64 个设备地址")
	}
	var page model.PortalPage
	if cfg.PortalPage != nil {
		page = *cfg.PortalPage
	}
	if err := page.Validate(); err != nil {
		return err
	}
	used := map[string]bool{}
	shared, _ := model.NormalizeSystemOrigin(plan.Origin)
	publicURLs := map[string]bool{}
	// Collect all targets before processing the first device. A public
	// sign-in form must never post back to another device's public page.
	targets := map[string]bool{}
	for _, device := range plan.Devices {
		if target, ok := model.NormalizeSystemOrigin(device.ControllerOrigin); ok {
			targets[target] = true
		}
	}
	fmt.Fprintln(guide, "接入设备 · 访客账号认证\n设备负责认证请求、访问控制和下线。请使用独立访客网络、受信任的 HTTPS 证书和受限访客策略。\n在设备上核对可达的 Halocta RADIUS 节点地址和对应认证源 IP 的共享密钥。此包不含密钥，也不会修改设备配置。不要把管理控制台作为外置 Portal。")
	devices := slices.Clone(plan.Devices)
	for i, d := range devices {
		ip, valid := model.DHCPIPv4(d.NAS)
		owner, entry, ok := inv.DeviceByIP(d.NAS)
		if !valid || ip.String() != d.NAS || !ok || entry.Name != d.Device ||
			strings.TrimSuffix(entry.IP, "/32") != d.NAS || !entry.AllowsProtocol("radius") || entry.RadiusSecret == "" {
			return errors.New("请为设备选择已启用 RADIUS 且配置共享密钥的独立 IPv4 认证地址")
		}
		vendor := portaldevice.NormalizeVendor(owner.Vendor)
		if d.Vendor == "" {
			d.Vendor = vendor
		} else if vendor != "" && vendor != d.Vendor {
			return errors.New("设备厂商与台账不一致，请刷新后核实")
		}
		profile, known := portaldevice.Lookup(d.Vendor)
		if !known {
			return errors.New("请选择支持的设备型号")
		}
		if d.Mode == "local" && d.ID == "" {
			d.ID = d.Vendor + "-" + strings.ReplaceAll(d.NAS, ".", "-")
		}
		if !model.ValidPortalGatewayID(d.ID) || used[d.ID] {
			return errors.New("请检查设备是否重复或入口标识无效")
		}
		used[d.ID] = true
		devices[i] = d
		fmt.Fprintf(guide, "\n%s · 设备 %s", profile.Name, owner.Name)
		if owner.Site != "" {
			fmt.Fprintf(guide, " · 站点 %s", owner.Site)
		}
		if entry.VDOM != "" {
			fmt.Fprintf(guide, " · VDOM / VRF %s", entry.VDOM)
		}
		fmt.Fprintf(guide, "\n认证源 IP %s · 认证 UDP 1812 · 可选计费 UDP 1813（默认端口，按现场核对）\n", d.NAS)
		if d.Radius != "" {
			if !portaldevice.ValidHost(d.Radius) {
				return errors.New("请核对交接备注中的 RADIUS 节点地址，或留空")
			}
			fmt.Fprintf(guide, "RADIUS 节点地址备注 %s（请在设备上核实）\n", d.Radius)
		}
		if d.Bridge != nil && (d.Mode != "external" || d.Vendor != "fortinet") {
			return errors.New("FortiAP 桥接仅适用于 Fortinet 外置认证")
		}
		switch d.Mode {
		case "local":
			if d.LoginOrigin != "" || d.LoginSlug != "" {
				return errors.New("设备内置页面无需外置登录域名或路径")
			}
			if d.ControllerOrigin != "" {
				return errors.New("设备内置页面无需回传地址")
			}
			fmt.Fprintln(guide, "设备内置页面 · 不填写外部跳转地址\n"+profile.Local)
			if profile.PagePack && files["halocta.zip"] == nil {
				pack, err := h3cPages(page)
				if err != nil {
					return err
				}
				files["halocta.zip"] = pack
			}
		case "external":
			if profile.Path == "" {
				return errors.New("该设备类型请使用内置页面和 RADIUS 认证")
			}
			if d.Bridge == nil || !d.Bridge.CheckOnly || d.ControllerOrigin != "" {
				if _, err := portaldevice.HTTPSOrigin(d.ControllerOrigin); err != nil {
					return err
				}
			}
			loginOrigin := shared
			if d.LoginOrigin != "" {
				origin, ok := model.NormalizePortalOrigin(d.LoginOrigin)
				if !ok {
					return errors.New("请使用外置登录页面的 HTTPS 域名，可附带端口，不含路径或参数")
				}
				d.LoginOrigin = origin
				if origin == shared {
					d.LoginOrigin = ""
				}
				loginOrigin = origin
			}
			if targets[loginOrigin] {
				return errors.New("外置登录地址不能与设备的表单回传地址相同")
			}
			if d.LoginSlug == "" {
				d.LoginSlug = "guest"
				if i > 0 {
					d.LoginSlug = fmt.Sprintf("guest-%d", i+1)
				}
			}
			loginURL := loginOrigin + portalingress.ControllerLoginPath(d.LoginSlug)
			if !model.ValidPortalSlug(d.LoginSlug) || publicURLs[loginURL] {
				return errors.New("请为同一域名和端口下的外置登录入口使用有效且唯一的公开路径")
			}
			publicURLs[loginURL] = true
			devices[i] = d
			ingress.Controllers = append(ingress.Controllers, portalingress.Controller{
				ID: d.ID, LoginOrigin: d.LoginOrigin, LoginSlug: d.LoginSlug,
				Vendor: d.Vendor, Origin: d.ControllerOrigin, Bridge: d.Bridge,
			})
			ingress.Page = cfg.PortalPage
			fmt.Fprintf(guide, "设备跳转地址 %s\n认证后返回地址 %s/portal/network/return\n", loginURL, loginOrigin)
			if b := d.Bridge; b != nil {
				if err := b.Validate(); err != nil {
					return err
				}
				fmt.Fprintln(guide, profile.Bridge)
				if b.FGTAuth {
					fmt.Fprintln(guide, "标准回传 · 核对 magic 和 post。账号表单只提交到预先配置的 HTTPS 地址。")
				} else {
					fmt.Fprintln(guide, "允许的跳转参数 ap_ip 和 ap_port", strings.Join(b.AccessPoints, "、"))
				}
				if b.CheckOnly {
					fmt.Fprintln(guide, "仅检查跳转。不会显示账号表单或发起认证。")
				} else if b.FGTAuth {
					fmt.Fprintln(guide, "表单回传地址", d.ControllerOrigin+profile.Path)
				} else {
					fmt.Fprintln(guide, "表单回传地址", d.ControllerOrigin+b.PostPath)
					fmt.Fprintf(guide, "账号字段 %s，密码字段 %s\n", b.UserField(), b.PassField())
					if b.SessionField != "" {
						fmt.Fprintln(guide, "会话字段", b.SessionField)
					}
					if b.ReturnField != "" {
						fmt.Fprintln(guide, "返回地址字段", b.ReturnField, loginOrigin+"/portal/network/return")
					}
				}
			} else {
				fmt.Fprintf(guide, "表单回传地址 %s%s\n%s\n", d.ControllerOrigin, profile.Path, profile.External)
			}
		default:
			return errors.New("请选择设备内置页面或 Halocta 外置页面")
		}
	}
	if len(ingress.Controllers) > 0 {
		fmt.Fprintln(guide, "\n部署外置页面")
		if slices.ContainsFunc(ingress.Controllers, func(c portalingress.Controller) bool { return c.LoginOrigin != "" }) {
			fmt.Fprintf(guide, "共享入口 %s。请将每台设备的登录域名解析到入口主机，按上方列出的地址配置设备跳转和认证后返回。\n所有域名共用端口且证书覆盖全部域名时，可直接使用 portal-ingress.json。使用不同端口或独立证书时，请按 nginx/README.txt 部署 nginx/portal.conf 和 portal-ingress-nginx.json。\n", plan.Origin)
		} else {
			fmt.Fprintln(guide, "将 portal-ingress.json 和与访客域名匹配的证书部署至独立 HTTPS 入口，使用 portal-ingress -config /etc/halocta/portal-ingress.json 启动。")
		}
		fmt.Fprintln(guide, "核对监听端口和证书路径。已有入口时请合并 controllers 和 page，保留原有 sites、监听及证书配置。\n认证前需能解析并访问访客入口和设备登录地址。用户从设备重定向进入页面，浏览器将表单直接提交至配置的设备。成功和失败以设备及实际访问结果为准。修改品牌后需重新导出部署。")
	}
	fmt.Fprintln(guide, "\n验收\n核对访客账号组、设备和认证方式匹配的 RADIUS 规则。分别测试允许和拒绝，检查认证日志、访问范围和到期断开。设备登录模式不调用网关审批接口。")
	// Save only the non-secret input needed to edit the appliance plan later.
	data, err := json.MarshalIndent(portalPlan{Origin: plan.Origin, Devices: devices}, "", "  ")
	if err != nil {
		return err
	}
	files["device-plan.json"] = data
	return nil
}

// The appliance reads these exact, case-sensitive names at the root of a zip.
func h3cPages(page model.PortalPage) ([]byte, error) {
	var out bytes.Buffer
	z := zip.NewWriter(&out)
	views := []struct{ name, state, message, logout string }{
		{"logon.htm", "local-login", "", ""},
		{"logonFail.htm", "local-login", "登录失败，请核对账号或联系管理员。", ""},
		{"logonSuccess.htm", "local-status", "认证成功", "logout"},
		{"online.htm", "local-status", "当前设备已在线", "logout"},
		{"busy.htm", "local-status", "正在处理接入请求，请稍后重试。", ""},
		{"logoffSuccess.htm", "local-status", "已退出访客网络", ""},
	}
	for _, v := range views {
		f, err := z.Create(v.name)
		if err != nil {
			return nil, err
		}
		if err := portalpage.Render(f, page, portalpage.View{State: v.state, Message: v.message, Confirm: v.logout, Gateway: true, Password: v.state == "local-login"}); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
