package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// TestEnrollUntilRefused: a node keeps trying to enroll while the
// management node cannot be reached — a site machine often comes up before
// its network does — and gives up only when its token is refused.
func TestEnrollUntilRefused(t *testing.T) {
	newAgent := func(url string) *agent {
		return &agent{
			management: url, stateDir: t.TempDir(), log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			client: &http.Client{Timeout: 2 * time.Second}, enrollRetry: 30 * time.Millisecond,
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	issue := func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"node_id": "n1", "site": "site-a", "node_token": "token-1", "services": []string{"tacacs"},
		})
	}

	// Nothing is listening yet, then the management node comes up on that
	// very address.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	a := newAgent("http://" + addr)
	go func() {
		for {
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			http.Serve(ln, http.HandlerFunc(issue))
			return
		}
	}()
	if err := a.enrollUntilRefused(ctx, "enroll-token"); err != nil {
		t.Fatalf("the node did not enroll once the management node came up: %v", err)
	}
	if a.state.NodeToken != "token-1" || a.state.NodeID != "n1" {
		t.Errorf("state = %+v", a.state)
	}
	if raw, err := os.ReadFile(filepath.Join(a.stateDir, stateFile)); err != nil || len(raw) == 0 {
		t.Errorf("the node's credential was not kept: %v", err)
	}

	// A management node that is there but failing is tried again, not given
	// up on.
	var healthy atomic.Bool
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !healthy.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		issue(w, r)
	}))
	t.Cleanup(failing.Close)
	go func() {
		time.Sleep(150 * time.Millisecond)
		healthy.Store(true)
	}()
	if err := newAgent(failing.URL).enrollUntilRefused(ctx, "enroll-token"); err != nil {
		t.Errorf("a management node answering 502 is not a refusal: %v", err)
	}

	// A refused token is: it takes a new one.
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(refusing.Close)
	began := time.Now()
	if err := newAgent(refusing.URL).enrollUntilRefused(ctx, "used-token"); err == nil {
		t.Fatal("a refused token enrolled")
	} else if time.Since(began) > 2*time.Second {
		t.Errorf("a refusal was not answered at once: %v", time.Since(began))
	}
}
