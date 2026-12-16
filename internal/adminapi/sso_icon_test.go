package adminapi

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestWebsiteIconDiscovery(t *testing.T) {
	const data = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a2sAAAAAASUVORK5CYII="
	pixel, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			fmt.Fprint(w, `<head><link rel="shortcut icon" href="/branding/logo.png"></head>`)
		case "/branding/logo.png", "/favicon.ico":
			w.Write(pixel)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	// Rewrite the fixture port in the test transport, keeping production URL checks intact.
	client := server.Client()
	client.Transport = iconFixtureTransport{client.Transport, strings.TrimPrefix(server.URL, "https://")}
	for _, path := range []string{"/app", "/no-page"} {
		u, _ := url.Parse("https://localhost" + path)
		icon, err := websiteIcon(context.Background(), client, u)
		if err != nil || icon != "data:image/png;base64,"+data {
			t.Fatalf("%s discovery failed: %v", path, err)
		}
	}
	for _, addr := range []string{"127.0.0.1", "169.254.169.254", "10.1.2.3", "192.168.1.1", "100.64.0.1", "::1", "::ffff:127.0.0.1", "224.0.0.1"} {
		if publicIconIP(netip.MustParseAddr(addr)) {
			t.Fatalf("non-public address %s accepted", addr)
		}
	}
}

type iconFixtureTransport struct {
	base http.RoundTripper
	host string
}

func (t iconFixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	req.URL.Host = t.host
	return t.base.RoundTrip(req)
}
