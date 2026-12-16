package adminapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/html"
)

// The client connects directly to a checked address while TLS still verifies the hostname.
var nonPublicIconNets = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func publicIconIP(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(nonPublicIconNets, func(p netip.Prefix) bool { return p.Contains(ip) })
}
func iconURL(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.User == nil && u.Hostname() != "" && (u.Port() == "" || u.Port() == "443")
}

var iconHTTP = &http.Client{
	Transport: &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 32 << 10, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, e := net.SplitHostPort(addr)
		if e != nil || port != "443" {
			return nil, errors.New("invalid icon address")
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
		if e != nil {
			return nil, e
		}
		for _, ip := range ips {
			if v := ip.Unmap(); publicIconIP(v) {
				return (&net.Dialer{}).DialContext(ctx, "tcp4", net.JoinHostPort(v.String(), port))
			}
		}
		return nil, errors.New("nonpublic icon address")
	}},
	CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 || !iconURL(r.URL) || !strings.EqualFold(r.URL.Host, via[0].URL.Host) {
			return http.ErrUseLastResponse
		}
		return nil
	},
}

func fetchIconResource(ctx context.Context, client *http.Client, u *url.URL, limit int64) ([]byte, *url.URL, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if e != nil {
		return nil, nil, e
	}
	res, e := client.Do(req)
	if e != nil {
		return nil, nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, nil, errors.New("resource unavailable")
	}
	b, e := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if int64(len(b)) > limit {
		return nil, nil, errors.New("resource too large")
	}
	return b, res.Request.URL, e
}
func websiteIcon(ctx context.Context, client *http.Client, launch *url.URL) (string, error) {
	candidates := []*url.URL{}
	page, base, e := fetchIconResource(ctx, client, launch, 512<<10)
	if e == nil {
		z := html.NewTokenizer(bytes.NewReader(page))
	scan:
		for len(candidates) < 4 {
			switch z.Next() {
			case html.ErrorToken:
				break scan
			case html.StartTagToken, html.SelfClosingTagToken:
				t := z.Token()
				if t.Data == "body" {
					break scan
				}
				if t.Data != "link" {
					continue
				}
				var href, rel string
				for _, a := range t.Attr {
					switch a.Key {
					case "href":
						href = a.Val
					case "rel":
						rel = strings.ToLower(a.Val)
					}
				}
				if href == "" || !(slices.Contains(strings.Fields(rel), "icon") || rel == "apple-touch-icon") {
					continue
				}
				u, err := base.Parse(href)
				if err == nil && iconURL(u) {
					candidates = append(candidates, u)
				}
			}
		}
	}
	fallback := launch.ResolveReference(&url.URL{Path: "/favicon.ico"})
	for _, u := range append(candidates, fallback) {
		data, _, err := fetchIconResource(ctx, client, u, 256<<10)
		if err != nil {
			continue
		}
		mime := http.DetectContentType(data)
		switch mime {
		case "image/png", "image/jpeg", "image/gif", "image/webp", "image/x-icon", "image/vnd.microsoft.icon":
			return "data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(data), nil
		}
	}
	return "", errors.New("未读取到网站图标，可上传图片")
}
func (s *Server) ssoIconPreview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, 403, "需要管理员权限")
		return
	}
	var req struct {
		Launch string `json:"launch_url"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if decode(r, &req) != nil {
		writeErr(w, 400, "无效的应用入口")
		return
	}
	u, err := url.Parse(req.Launch)
	if err != nil || !iconURL(u) {
		writeErr(w, 400, "网站须通过 HTTPS 标准端口访问，内网应用也可上传图标")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 7*time.Second)
	defer cancel()
	icon, err := websiteIcon(ctx, iconHTTP, u)
	if err != nil {
		writeErr(w, 422, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"image": icon})
}
