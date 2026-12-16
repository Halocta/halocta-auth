package adminapi

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
)

func portalNginxOrigins(portal *model.PortalSettings, sharedOrigin string, deviceOrigins ...string) []string {
	origins := []string{sharedOrigin}
	if portal != nil {
		if portal.PortalOrigin != "" {
			origins = append(origins, portal.PortalOrigin)
		}
		for _, profile := range portal.Portals {
			if profile.PortalOrigin != "" {
				origins = append(origins, profile.PortalOrigin)
			}
		}
	}
	// Device forms may share a host with one another or a site portal.
	// Only the ingress routes their per-device paths.
	for _, origin := range deviceOrigins {
		if origin != "" && !slices.Contains(origins, origin) {
			origins = append(origins, origin)
		}
	}
	return origins
}

// Avoid binding the cleartext backend to a public listener's port. The same
// address is used in the optional ingress JSON and every generated server.
func portalNginxListen(portal *model.PortalSettings, sharedOrigin string, deviceOrigins ...string) string {
	used := make(map[string]bool)
	for _, raw := range portalNginxOrigins(portal, sharedOrigin, deviceOrigins...) {
		if u, err := url.Parse(raw); err == nil {
			used[u.Port()] = true
		}
	}
	port := 18843
	for used[strconv.Itoa(port)] {
		port++
	}
	return "127.0.0.1:" + strconv.Itoa(port)
}

// addPortalNginx generates an optional HTTP-context include for the guest
// host. No service configuration or credentials are read from the machine.
func addPortalNginx(files map[string][]byte, portal *model.PortalSettings, sharedOrigin string, deviceOrigins ...string) error {
	backend := portalNginxListen(portal, sharedOrigin, deviceOrigins...)
	var conf strings.Builder
	conf.WriteString("# Dedicated guest ingress. Include once inside http {}. See nginx/README.txt.\n")
	seen := make(map[string]bool)
	var sharedHost string
	for i, raw := range portalNginxOrigins(portal, sharedOrigin, deviceOrigins...) {
		// Only emit validated literal hostnames and decimal ports. Never
		// interpolate free-form portal labels, URLs or descriptions.
		u, err := portaldevice.HTTPSOrigin(raw)
		if err != nil {
			return err
		}
		if i == 0 {
			sharedHost = u.Host
		} else {
			if normalized, ok := model.NormalizePortalOrigin(raw); !ok || normalized != raw {
				return errors.New("请核对门户独立域名和 HTTPS 端口")
			}
		}
		name := strings.ToLower(u.Hostname())
		port := u.Port()
		if port == "" {
			port = "443"
		}
		listen := port
		if strings.Contains(name, ":") {
			name = "[" + name + "]"
			listen = "[::]:" + port
		}
		if seen[name+":"+port] {
			return errors.New("门户域名和端口重复，使用共享入口的门户请留空独立域名")
		}
		seen[name+":"+port] = true
		hostPattern := regexp.QuoteMeta(name) + ":" + port
		if port == "443" {
			hostPattern = regexp.QuoteMeta(name) + "(:443)?"
		}
		fmt.Fprintf(&conf, `
server {
    listen %s ssl;
    server_name %s;
    ssl_certificate /etc/halocta/tls/%s/fullchain.pem;
    ssl_certificate_key /etc/halocta/tls/%s/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    access_log off;
    client_max_body_size 128k;
    if ($http_host !~* "^%s$") { return 421; }
`, listen, name, name, name, hostPattern)
		if i > 0 {
			conf.WriteString(`
    # Machine APIs and legacy inventory paths stay on the shared ingress.
    location ^~ /portal/api/ { return 404; }
    location ^~ /portal/device/ { return 404; }
`)
		}
		fmt.Fprintf(&conf, `
    location ^~ /portal/ {
        proxy_http_version 1.1;
        proxy_set_header Host $http_host;
        proxy_set_header Connection "";
        proxy_set_header Forwarded "";
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header X-Halocta-Portal-Site "";
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto https;
        proxy_cache off;
        proxy_redirect off;
        proxy_read_timeout 40s;
        proxy_pass http://%s;
    }
    location / { return 404; }
}
`, backend)
	}
	files["nginx/portal.conf"] = []byte(conf.String())
	files["nginx/README.txt"] = []byte(fmt.Sprintf(`可选部署方式 · Nginx 终止访客 HTTPS

1. 仅在独立的访客入口主机使用。将共享入口和所有独立域名的 DNS 指向该主机，确保访客认证前可解析并访问各 HTTPS 端口。
2. 按 portal.conf 中的路径安装与各主机名匹配的证书链和配套私钥。若使用内部 CA，请提前让终端信任它。配置包不含 TLS 私钥。
3. 在同一网络命名空间使用 portal-ingress-nginx.json 启动 portal-ingress，监听 %s。不要同时使用直连 TLS 的 portal-ingress.json。核实各站点 HTTPS 后端与 upstream_ca_file。
4. 核对域名、端口、证书路径及现有监听冲突。将 portal.conf 作为访客 Nginx 的 http 配置片段载入。先运行 nginx -t，通过后再重载该实例。请保留原始 Host、端口及请求路径。
5. 入口主机执行 curl -fsS -H 'Host: %s' http://%s/healthz。对外只代理 /portal/ 下的请求。网关继续使用共享入口。外置认证设备请逐台填写 README.txt 中对应的跳转地址和认证后返回地址。用真实终端检查跳转、登录与放行。

新增或更改独立域名后同步更新 DNS、证书、入口路由及 Nginx。重新下载生成的新密钥须与现有站点和网关配置核对，避免仅替换一端。详见 docs/portal-domains.md。
`, backend, sharedHost, backend))
	return nil
}
