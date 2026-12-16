package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"halocta/internal/model"
)

// Guest sessions are live observations. Never add them to the event spool,
// diagnostics or logs. A failed send is superseded by the next snapshot.
func runGuestSessionReports(ctx context.Context, configURL string, snapshot func() model.GuestSessionReport, interval time.Duration) {
	u, err := url.Parse(configURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !net.ParseIP(u.Hostname()).IsLoopback() ||
		u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.EscapedPath() != "/v1/local/config" {
		return
	}
	u.Path = "/v1/local/guest-sessions"
	client := &http.Client{
		Transport:     &http.Transport{IdleConnTimeout: 30 * time.Second},
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		sendGuestSessionReport(ctx, client, u.String(), snapshot())
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func sendGuestSessionReport(ctx context.Context, client *http.Client, endpoint string, report model.GuestSessionReport) {
	raw, err := marshalGuestSessionReport(report)
	if err != nil {
		return
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(r)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	// There is no response payload to retain, even on errors.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
}

func marshalGuestSessionReport(report model.GuestSessionReport) ([]byte, error) {
	const maxBody = 8 << 20
	if report.Sessions == nil {
		report.Sessions = []model.GuestSession{}
	}
	if len(report.Sessions) > 4096 {
		report.Sessions = report.Sessions[:4096]
		report.Truncated = true
	}
	for {
		raw, err := json.Marshal(report)
		if err != nil || len(raw) <= maxBody {
			return raw, err
		}
		// Keep the snapshot atomic. A partial list must not be mistaken for
		// a complete report when it replaces the previous observation.
		report.Sessions = report.Sessions[:len(report.Sessions)/2]
		report.Truncated = true
	}
}
