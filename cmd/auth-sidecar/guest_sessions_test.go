package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestGuestSessionReportBounds(t *testing.T) {
	check := func(report model.GuestSessionReport, count int, truncated bool) {
		t.Helper()
		raw, err := marshalGuestSessionReport(report)
		if err != nil || len(raw) > 8<<20 {
			t.Fatalf("report length %d, error %v", len(raw), err)
		}
		var got model.GuestSessionReport
		if err = json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		if got.Version != report.Version || got.Truncated != truncated || got.Sessions == nil || len(got.Sessions) != count {
			t.Errorf("version=%d truncated=%v count=%d", got.Version, got.Truncated, len(got.Sessions))
		}
	}
	check(model.GuestSessionReport{Version: 1}, 0, false)
	check(model.GuestSessionReport{Version: 2, Truncated: true}, 0, true)
	check(model.GuestSessionReport{Version: 3, Sessions: make([]model.GuestSession, 4097)}, 4096, true)
	report := model.GuestSessionReport{Version: 4, Sessions: []model.GuestSession{{Visitor: "first"}, {Visitor: strings.Repeat("x", 8<<20)}}}
	check(report, 1, true)
	check(model.GuestSessionReport{Version: 5, Sessions: report.Sessions[1:]}, 0, true)
	if report.Truncated || len(report.Sessions) != 2 || report.Sessions[0].Visitor != "first" {
		t.Fatal("source report changed")
	}
}

func TestGuestSessionReporting(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var calls atomic.Int32
	started := make(chan struct{})
	agent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.URL.RequestURI() != "/v1/local/guest-sessions" || r.Method != "POST" ||
			r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected guest session request")
		}
		var report model.GuestSessionReport
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil || report.Version != int64(n) || report.Sessions == nil {
			t.Errorf("report %d invalid", n)
		}
		switch n {
		case 1:
			if len(report.Sessions) != 1 || report.Sessions[0].Portal != "lobby" {
				t.Error("missing initial snapshot")
			}
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		case 2:
			http.Error(w, "busy", http.StatusServiceUnavailable)
		case 3:
			if len(report.Sessions) != 0 || report.Truncated {
				t.Error("empty replacement snapshot not preserved")
			}
			io.WriteString(w, `{"ok":true}`)
		case 4:
			close(started)
			select {
			case <-r.Context().Done():
			case <-time.After(2 * time.Second):
				t.Error("in-flight report not canceled")
			}
		default:
			t.Error("overlapping requests")
		}
	}))
	defer agent.Close()
	defer cancel()
	var snapshots atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		runGuestSessionReports(ctx, agent.URL+"/v1/local/config", func() model.GuestSessionReport {
			report := model.GuestSessionReport{Version: int64(snapshots.Add(1))}
			if report.Version == 1 {
				report.Sessions = []model.GuestSession{{Portal: "lobby"}}
			}
			return report
		}, 10*time.Millisecond)
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no repeated reporting")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("reporter still running")
	}
	if snapshots.Load() != 4 || calls.Load() != 4 {
		t.Fatal("reporter followed a redirect, reused an old snapshot or continued after shutdown")
	}
}

func TestGuestSessionReportLocalOnly(t *testing.T) {
	for _, endpoint := range []string{
		"http://192.0.2.1/v1/local/config", "http://localhost/v1/local/config",
		"http://user@127.0.0.1/v1/local/config", "http://127.0.0.1/v1/local/config?site=other",
		"http://127.0.0.1/v1/local/config#fragment", "http://127.0.0.1/v1/other/config",
		"ftp://127.0.0.1/v1/local/config",
	} {
		runGuestSessionReports(t.Context(), endpoint, func() model.GuestSessionReport {
			t.Fatalf("untrusted destination sampled a portal snapshot")
			return model.GuestSessionReport{}
		}, time.Second)
	}
}
