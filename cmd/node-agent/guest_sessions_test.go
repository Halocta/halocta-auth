package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLocalGuestSessions(t *testing.T) {
	const empty = `{"version":12,"sessions":[]}`
	const sample = `{"version":12,"sessions":[{"visitor":"sample"}],"truncated":true}`
	const maxBody = 8 << 20
	var received atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
		if r.URL.RequestURI() != "/v1/node/guest-sessions" || r.Method != "POST" ||
			r.Header.Get("Authorization") != "Bearer node-token" || r.Header.Get("Cookie") != "" ||
			r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected destination, credentials or caller headers")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		switch strings.TrimSpace(string(body)) {
		case empty, sample:
			io.WriteString(w, `{"ok":true,"other":"private"}`)
		case `{"version":1,"sessions":[]}`:
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		case `{"version":2,"sessions":[]}`:
			http.Error(w, "private", http.StatusForbidden)
		case `{"version":3,"sessions":[]}`:
			io.WriteString(w, `{"ok":false}`)
		case `{"version":4,"sessions":[]}`:
			io.WriteString(w, `{"ok":true}`+strings.Repeat(" ", 16<<10))
		case `{"version":5,"sessions":[]}`:
			w.WriteHeader(http.StatusAccepted)
			io.WriteString(w, `{"ok":true}`)
		default:
			io.WriteString(w, "private invalid response")
		}
	}))
	defer upstream.Close()
	a := agent{services: []string{"radius"}, client: upstream.Client(), management: upstream.URL}
	a.state.NodeToken = "node-token"
	const local = "127.0.0.1:8080"
	const path = "/v1/local/guest-sessions"
	const jsonType = "application/json"
	send := func(addr, origin, media, uri, body string, want int) {
		t.Helper()
		r := httptest.NewRequest("POST", uri, strings.NewReader(body))
		r.RemoteAddr = addr
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		r.Header.Set("Content-Type", media)
		r.Header.Set("Authorization", "Bearer override")
		r.Header.Set("Cookie", "browser-cookie")
		r.Header.Set("X-Forwarded-For", "192.0.2.1")
		rec := httptest.NewRecorder()
		a.serveGuestSessions(rec, r)
		if rec.Code != want || rec.Header().Get("Cache-Control") != "no-store" || strings.Contains(rec.Body.String(), "private") {
			t.Errorf("status=%d, want %d, redacted reply expected", rec.Code, want)
		}
		if want == 200 && (rec.Header().Get("Content-Type") != jsonType || rec.Body.String() != `{"ok":true}`) {
			t.Error("unexpected acknowledgment")
		}
	}
	send("192.0.2.1:80", "", jsonType, path, sample, 403)
	send(local, "null", jsonType, path, sample, 403)
	send(local, "https://example.com", jsonType, path, sample, 403)
	send(local, "", "text/plain", path, sample, 400)
	send(local, "", jsonType, path+"?site=other", sample, 400)
	send(local, "", jsonType, path, "broken-json", 400)
	send(local, "", jsonType, path, empty+strings.Repeat(" ", maxBody-len(empty)+1), 400)
	a.state.ServiceRevision = 1
	a.state.Services = []string{"tacacs"}
	send(local, "", jsonType, path, sample, 403)
	if received.Load() != 0 {
		t.Fatal("invalid reports forwarded")
	}
	a.state.Services = []string{"radius"}
	send("[::1]:8080", "", jsonType+"; charset=utf-8", path, empty, 200)
	send(local, "", jsonType, path, sample, 200)
	send(local, "", jsonType, path, empty+strings.Repeat(" ", maxBody-len(empty)), 200)
	for _, version := range []string{"1", "2", "3", "4", "5", "6"} {
		send(local, "", jsonType, path, `{"version":`+version+`,"sessions":[]}`, 503)
	}
	if received.Load() != 9 {
		t.Fatal("unexpected forwarding count or redirect followed")
	}
}
