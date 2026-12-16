package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalPortalGrant(t *testing.T) {
	var forwarded atomic.Int32
	const lookup = `{"action":"lookup","grant":{"portal":"office"}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		forwarded.Add(1)
		if r.URL.RequestURI() != "/v1/node/portal-grant" || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer node-token" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong destination, credentials or headers")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		switch string(body) {
		case lookup:
			io.WriteString(w, `{"allowed":false,"reason":"portal grant denied"}`)
		case `{"action":"activate"}`:
			http.Error(w, "private upstream information", 403)
		case `{"action":"check"}`:
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		case `{"action":"reserve"}`:
			io.WriteString(w, `{"allowed":false}`+strings.Repeat(" ", 16<<10))
		default:
			io.WriteString(w, "<html>private error page</html>")
		}
	}))
	defer upstream.Close()
	a := agent{services: []string{"radius"}, client: upstream.Client(), management: upstream.URL}
	a.state.NodeToken = "node-token"
	send := func(addr, origin, media, path, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.RemoteAddr = addr
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Content-Type", media)
		r.Header.Set("Authorization", "Bearer override")
		r.Header.Set("Cookie", "browser-cookie")
		rec := httptest.NewRecorder()
		a.servePortalGrant(rec, r)
		if rec.Code != want || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "private") {
			t.Fatalf("status=%d, want %d: %s", rec.Code, want, rec.Body.String())
		}
		if want == 200 && (rec.Header().Get("Content-Type") != "application/json" || !strings.Contains(rec.Body.String(), `"allowed":false`)) {
			t.Fatal("business denial lost")
		}
	}
	const local = "127.0.0.1:8080"
	const path = "/v1/local/portal-grant"
	const media = "application/json"
	send("192.0.2.1:80", "", media, path, lookup, 403)
	send(local, "https://example.com", media, path, lookup, 403)
	send(local, "", "text/plain", path, lookup, 400)
	send(local, "", media, path+"?site=other", lookup, 400)
	send(local, "", media, path, "bad-json", 400)
	send(local, "", media, path, lookup+strings.Repeat(" ", 8192), 400)
	a.state.ServiceRevision = 1
	a.state.Services = []string{"tacacs"}
	send(local, "", media, path, lookup, 403)
	if forwarded.Load() != 0 {
		t.Fatal("untrusted request forwarded")
	}
	a.state.Services = []string{"radius"}
	send("[::1]:8080", "", media+"; charset=utf-8", path, lookup, 200)
	send(local, "", media, path, `{"action":"activate"}`, 503)
	send(local, "", media, path, `{"action":"check"}`, 503)
	send(local, "", media, path, `{"action":"reserve"}`, 503)
	send(local, "", media, path, `{}`, 503)
	if forwarded.Load() != 5 {
		t.Fatal("unexpected forwarding count")
	}
}
