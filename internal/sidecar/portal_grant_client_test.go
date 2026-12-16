package sidecar

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestNodePortalGrantClient(t *testing.T) {
	g := model.PortalGrant{ID: strings.Repeat("a", 32), Network: strings.Repeat("b", 64), MAC: "02:00:00:00:00:01", Portal: "office", Version: 1, State: "active"}
	req := model.PortalGrantRequest{Action: "activate", Grant: g}
	var redirects atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirected" {
			redirects.Add(1)
			return
		}
		var got model.PortalGrantRequest
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" ||
			json.NewDecoder(r.Body).Decode(&got) != nil || got != req {
			t.Error("invalid portal grant request")
		}
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/redirected", http.StatusTemporaryRedirect)
		case "/unavailable":
			http.Error(w, "private service details", 503)
		case "/denied":
			json.NewEncoder(w).Encode(model.PortalGrantResult{Reason: "denied"})
		case "/empty":
			w.Write([]byte("{}"))
		case "/missing":
			w.Write([]byte(`{"allowed":true}`))
		case "/large":
			w.Write([]byte(`{"allowed":false}` + strings.Repeat(" ", 16384)))
		case "/slow":
			<-r.Context().Done()
		default:
			b := g
			switch r.URL.Path {
			case "/site":
				b.Network = strings.Repeat("c", 64)
			case "/station":
				b.MAC = "02:00:00:00:00:02"
			case "/replayed":
				b.ID = strings.Repeat("d", 32)
			case "/stale":
				b.Version++
			case "/state":
				b.State = "reserved"
			case "/portal":
				b.Portal = "other"
			}
			json.NewEncoder(w).Encode(model.PortalGrantResult{Allowed: true, Grant: &b})
		}
	}))
	defer server.Close()
	result, err := NodePortalGrants(server.URL+"/v1/local/portal-grant").PortalGrant(t.Context(), req)
	if err != nil || !result.Allowed || result.Grant == nil || *result.Grant != g {
		t.Fatalf("activation failed: %+v %v", result, err)
	}
	result, err = NodePortalGrants(server.URL+"/denied").PortalGrant(t.Context(), req)
	if err != nil || result.Allowed || result.Reason != "denied" {
		t.Fatal("business denial misclassified")
	}
	for _, path := range []string{"/redirect", "/unavailable", "/empty", "/missing", "/large", "/site", "/station", "/replayed", "/stale", "/state", "/portal"} {
		result, err = NodePortalGrants(server.URL+path).PortalGrant(t.Context(), req)
		if err == nil || result.Allowed || result.Grant != nil || strings.Contains(err.Error(), "private") {
			t.Fatalf("%s: %+v %v", path, result, err)
		}
	}
	if redirects.Load() != 0 {
		t.Fatal("followed redirect")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := NodePortalGrants(server.URL+"/slow").PortalGrant(ctx, req); err == nil || portalGrantHTTP.Timeout <= 0 {
		t.Fatal("missing timeout")
	}
	if _, err := NodePortalGrants("http://192.0.2.1:8482/v1/local/portal-grant").PortalGrant(t.Context(), req); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatal("nonlocal node agent accepted")
	}
}
