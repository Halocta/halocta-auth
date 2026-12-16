package adminapi

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
	"halocta/internal/portalingress"
	"halocta/internal/sidecar"
	"halocta/internal/snapshot"
	"halocta/internal/store"
)

// A plan is a download, never a live change. Gateway and approval credentials
// are freshly generated in memory and are never recorded in settings or audit.
type portalPlan struct {
	Origin  string             `json:"origin"`
	Sites   []portalSitePlan   `json:"sites"`
	Devices []portalDevicePlan `json:"devices,omitempty"`
}
type portalSitePlan struct {
	Site     string              `json:"site"`
	Node     string              `json:"node"`
	Upstream string              `json:"upstream"`
	Gateways []portalGatewayPlan `json:"gateways"`
}
type portalGatewayPlan struct {
	ID     string `json:"id"`
	Device string `json:"device"`
	NAS    string `json:"nas"`
	Subnet string `json:"subnet"`
}

func (s *Server) portalDeployment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, 403, "administrator required")
		return
	}
	var plan portalPlan
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if err := decode(r, &plan); err != nil {
		writeErr(w, 400, "invalid deployment plan")
		return
	}
	cfg, version, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, 500, "configuration unavailable")
		return
	}
	if err := s.checkPortalOrigins(r.Context(), plan, cfg.Portal); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	dist := s.dist()
	if dist == nil {
		writeErr(w, 503, "node inventory unavailable")
		return
	}
	nodes, err := dist.ListNodes(r.Context())
	if err != nil {
		writeErr(w, 500, "node inventory unavailable")
		return
	}
	files, err := portalFiles(plan, cfg, nodes)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, data := range files {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		h.SetMode(0600)
		f, err := z.CreateHeader(h)
		if err == nil {
			_, err = f.Write(data)
		}
		if err != nil {
			writeErr(w, 500, "cannot create archive")
			return
		}
	}
	if err := z.Close(); err != nil {
		writeErr(w, 500, "cannot finish archive")
		return
	}
	s.audit(r, "portal.deployment.download", map[string]any{"sites": len(plan.Sites), "devices": len(plan.Devices), "config_version": version})
	w.Header().Set("Content-Disposition", `attachment; filename="halocta-portal.zip"`)
	w.Header().Set("Content-Type", "application/zip")
	w.Write(buf.Bytes())
}

func portalKey() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func portalPort(origin string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || !model.ValidPortalOrigin(origin) || strings.HasSuffix(origin, ":") {
		return "", errors.New("请输入有效的 HTTPS 地址，不带路径或末尾斜杠")
	}
	if u.Port() == "" {
		return ":443", nil
	}
	n, err := strconv.Atoi(u.Port())
	if err != nil || n < 1 || n > 65535 {
		return "", errors.New("HTTPS 端口需在 1 至 65535 之间")
	}
	return ":" + u.Port(), nil
}

func portalFiles(plan portalPlan, cfg model.Config, nodes []store.Node) (map[string][]byte, error) {
	if len(plan.Sites) == 0 && len(plan.Devices) == 0 {
		return nil, errors.New("请添加站点或接入设备")
	}
	if len(plan.Sites) > 0 && (cfg.Portal == nil || !cfg.Portal.GatewayEnabled) {
		return nil, errors.New("请先在门户管理中启用通用网关并保存设备")
	}
	inv, err := snapshot.Build(0, model.Config{Devices: cfg.Devices})
	if err != nil {
		return nil, errors.New("设备台账无效")
	}
	files := make(map[string][]byte)
	ingress := portalingress.Config{Origin: plan.Origin}
	upstreams := map[string]bool{}
	var guide strings.Builder
	if err := addPortalDevices(plan, cfg, inv, files, &ingress, &guide); err != nil {
		return nil, err
	}
	if len(plan.Sites) == 0 && len(ingress.Controllers) == 0 {
		files["README.txt"] = []byte(guide.String())
		return files, nil
	}
	listen, err := portalPort(plan.Origin)
	if err != nil {
		return nil, err
	}
	var gatewayArgs strings.Builder
	if len(plan.Sites) > 0 {
		ingress.PortalOrigins = portalNginxOrigins(cfg.Portal, plan.Origin)[1:]
		for _, origin := range ingress.PortalOrigins {
			if canonical, ok := model.NormalizePortalOrigin(origin); !ok || origin != canonical {
				return nil, errors.New("请核对门户独立域名和 HTTPS 端口")
			}
			fmt.Fprintf(&gatewayArgs, " --portal-origin '%s'", origin)
		}
		fmt.Fprintf(&guide, `统一入口 %s
本包仅包含所选站点，重新生成会更换密钥。请保护文件、备份旧配置，同时更新对应服务，避免中断现有站点。
1. 仅在访客入口主机安装 portal-ingress，按以下两种方式之一部署。请将各域名 DNS 指向入口主机，并确保终端认证前可解析、访问。私有 CA 请配置 upstream_ca_file。
   直连 HTTPS 使用 portal-ingress.json，所有域名须共用一个端口，入口证书须覆盖所有域名。
   使用独立证书或不同端口时，按 nginx/README.txt 部署 nginx/portal.conf 和 portal-ingress-nginx.json，保留原始 Host。请勿同时启用两份入口配置。
2. 各站点将对应 portal.json 设为 auth-sidecar 的 HALOCTA_PORTAL_CONFIG，安装匹配后端主机名的 TLS 证书，限制配置和密钥仅服务账号可读。原有 SMTP 等本机设置需要合并。
3. 将各自 gateway.key 单独交给对应网关。按 guest-portal.md 配置访客 VLAN、接口、DNS 和路由。网关参数 --portal 使用统一入口地址，--bind 填访客网段上的网关地址。审批密钥只交给企业审批服务。
4. 核对放行策略和站点企业应用，启动各服务后在门户管理中核对节点上报及网关连接，用真实终端测试登录、审批、放行和过期。请勿直接将整包分发到网关。
`, plan.Origin)
		if gatewayArgs.Len() > 0 {
			fmt.Fprintf(&guide, "\n请在 gateway.py 或 unifi.py 启动参数中追加以下门户域名，并在访客网络中允许访问这些地址。\n%s\n", strings.TrimSpace(gatewayArgs.String()))
		}
	}
	for _, site := range plan.Sites {
		if !model.ValidPortalGatewayID(site.Site) || len(site.Gateways) == 0 {
			return nil, errors.New("每个站点至少需要一个网关")
		}
		if !slices.ContainsFunc(nodes, func(n store.Node) bool {
			return n.ID == site.Node && n.Site == site.Site && n.Enrolled && !n.Disabled && slices.Contains(n.Services, "radius")
		}) {
			return nil, fmt.Errorf("%s 请选择同站点已注册且启用 RADIUS 的节点", site.Site)
		}
		port, err := portalPort(site.Upstream)
		if err != nil {
			return nil, err
		}
		parsed, _ := url.Parse(site.Upstream)
		address := net.JoinHostPort(strings.ToLower(parsed.Hostname()), strings.TrimPrefix(port, ":"))
		if upstreams[address] {
			return nil, errors.New("不同站点需要独立的 HTTPS 后端")
		}
		upstreams[address] = true
		route := portalingress.Site{ID: site.Site, Upstream: site.Upstream}
		listener := sidecar.PortalConfig{Origin: plan.Origin, IngressSite: site.Site, Listen: port, CertFile: "/etc/halocta/tls/site.crt", KeyFile: "/etc/halocta/tls/site.key"}
		dir := "sites/" + site.Site + "/"
		if cfg.Portal.AnyPortal(func(v model.PortalSettings) bool { return v.ExternalApproval }) {
			listener.ApprovalKey = portalKey()
			files[dir+"approval.key"] = []byte(listener.ApprovalKey + "\n")
		}
		fmt.Fprintf(&guide, "\n站点 %s · 节点 %s · %s\n", site.Site, site.Node, site.Upstream)
		for _, g := range site.Gateways {
			if !model.ValidPortalGatewayID(g.ID) {
				return nil, errors.New("网关 ID 格式无效")
			}
			d, _, ok := inv.DeviceByIP(g.NAS)
			if !ok || d.Name != g.Device || !cfg.Portal.AllowsGateway(d) {
				return nil, errors.New("网关地址与已保存的访客设备不匹配，请刷新后核对")
			}
			key := portalKey()
			listener.Gateways = append(listener.Gateways, sidecar.PortalGatewayConfig{ID: g.ID, NAS: g.NAS, Subnet: g.Subnet, Key: key})
			route.Gateways = append(route.Gateways, g.ID)
			files["gateways/"+g.ID+"/gateway.key"] = []byte(key + "\n")
			fmt.Fprintf(&guide, "网关 %s · NAS %s · 访客网段 %s\n", g.ID, g.NAS, g.Subnet)
			if portaldevice.NormalizeVendor(d.Vendor) == "unifi" {
				fmt.Fprintf(&guide, "UniFi Network API 模式使用 portal-gateway/unifi.py，保留现有网关和路由。按 guest-portal.md 配置 HTTPS、独立的 Network API 密钥和站点 ID。适配器参数 --id %s --subnet %s --portal %s%s --key-file gateways/%s/gateway.key，--bind 为适配器监听 IP。\n", g.ID, g.Subnet, plan.Origin, gatewayArgs.String(), g.ID)
			}
		}
		if _, err := sidecar.NewPortal(listener, sidecar.Deps{}); err != nil {
			return nil, err
		}
		payload, err := json.MarshalIndent(listener, "", "  ")
		if err != nil {
			return nil, err
		}
		files[dir+"portal.json"] = payload
		ingress.Sites = append(ingress.Sites, route)
	}
	if _, err := portalingress.New(ingress, nil); err != nil {
		return nil, err
	}
	type ingressConfig struct {
		portalingress.Config
		Listen   string `json:"listen"`
		CertFile string `json:"cert_file,omitempty"`
		KeyFile  string `json:"key_file,omitempty"`
	}
	files["portal-ingress.json"], err = json.MarshalIndent(ingressConfig{ingress, listen, "/etc/halocta/tls/guest.crt", "/etc/halocta/tls/guest.key"}, "", "  ")
	if err != nil {
		return nil, err
	}
	// Device-only bundles must not expose unrelated site portal origins.
	var sitePortal *model.PortalSettings
	if len(plan.Sites) > 0 {
		sitePortal = cfg.Portal
	}
	var deviceOrigins []string
	for _, controller := range ingress.Controllers {
		if controller.LoginOrigin != "" {
			deviceOrigins = append(deviceOrigins, controller.LoginOrigin)
		}
	}
	if sitePortal != nil || len(deviceOrigins) > 0 {
		if err := addPortalNginx(files, sitePortal, plan.Origin, deviceOrigins...); err != nil {
			return nil, err
		}
		files["portal-ingress-nginx.json"], err = json.MarshalIndent(ingressConfig{Config: ingress, Listen: portalNginxListen(sitePortal, plan.Origin, deviceOrigins...)}, "", "  ")
	}
	files["README.txt"] = []byte(guide.String())
	return files, err
}
