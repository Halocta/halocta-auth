package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestConsoleDoesNotServeGuestPortal(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("console index"), 0600); err != nil {
		t.Fatal(err)
	}
	h := withConsoleUI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), dir)
	for _, path := range []string{
		"/portal", "/portal/", "/portal/network/return",
		"/portal/device/fortinet-lab/login?magic=private",
		"/portal/device/fortinet-lab/login/private?ap_ip=192.0.2.1&ap_port=2066",
		"/%70ortal/device/test/login", "/unused/../portal/device/test/login",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		body := w.Body.String()
		if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" ||
			!strings.Contains(body, "访客入口") || strings.Contains(body, "private") || strings.Contains(body, "console index") {
			t.Errorf("unexpected response to %s: %d %q", path, w.Code, body)
		}
	}
	for _, path := range []string{"/", "/guest-access", "/portal-settings"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != http.StatusOK || w.Body.String() != "console index" {
			t.Errorf("missing console for %s", path)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/v1/portal/device-profiles", nil))
	if w.Code != http.StatusNoContent {
		t.Errorf("portal management API returned %d", w.Code)
	}
}

func TestConsoleMissingResourcesAreNotNavigation(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("console index"), 0600); err != nil {
		t.Fatal(err)
	}
	h := withConsoleUI(http.NotFoundHandler(), dir)
	for _, target := range []string{
		"/assets/main-old.js?v=private", "/assets/chunk-old.css", "/assets/old-font.woff2",
		"/assets/nested/resource", "/assets/", "/assets", "/%61ssets/old.js",
		"/halocta-theme.css", "/auth.webmanifest", "/halocta.svg", "/third-party/old-notice",
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != http.StatusNotFound || w.Header().Get("Cache-Control") != "no-store" ||
			strings.Contains(w.Header().Get("Content-Type"), "text/html") ||
			strings.Contains(w.Body.String(), "console index") || strings.Contains(w.Body.String(), "private") {
			t.Errorf("%s returned %d %q %q", target, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
}

func TestConsoleSwitchesBuildWithoutServingAStaleEntry(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	h := withConsoleUI(http.NotFoundHandler(), dir)
	for _, target := range []string{"/", "/deployment", "/index.html"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Cache-Control") != "no-store" ||
			strings.Contains(w.Body.String(), "assets/") {
			t.Errorf("incomplete bundle at %s returned %d %q", target, w.Code, w.Body.String())
		}
	}

	// Reproducible archives can preserve the same modification time across builds.
	// A stale 304 here leaves the tab pointing at chunks that no longer exist.
	stamp := time.Unix(1700000000, 0).UTC()
	file := filepath.Join(dir, "index.html")
	for _, version := range []string{"first", "second"} {
		html := `<script type="module" src="/assets/` + version + `.js"></script>`
		if err := os.WriteFile(file, []byte(html), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(file, stamp, stamp); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"/", "/users", "/portal-settings", "/sites/south.east/settings"} {
			req := httptest.NewRequest(http.MethodGet, target, nil)
			if version == "second" {
				req.Header.Set("If-Modified-Since", stamp.Format(http.TimeFormat))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-cache" ||
				!strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || w.Body.String() != html {
				t.Errorf("build %s at %s returned %d %q", version, target, w.Code, w.Body.String())
			}
		}
	}
}

func TestConsoleExistingResourcesAndAPI(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "assets"), 0700); err != nil {
		t.Fatal(err)
	}
	h := withConsoleUI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/export.json" {
			t.Errorf("unexpected API path %q", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}), dir)
	for _, file := range []struct{ path, body, mime string }{
		{"assets/module.js", "export const ok=true", "javascript"},
		{"assets/styles.css", "body{}", "text/css"},
		{"auth.webmanifest", "{}", "application/manifest+json"},
		{"setup.html", "<!doctype html>", "text/html"},
	} {
		if err := os.WriteFile(filepath.Join(dir, file.path), []byte(file.body), 0600); err != nil {
			t.Fatal(err)
		}
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, "/"+file.path, nil))
			if w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Type"), file.mime) ||
				(method == http.MethodGet && w.Body.String() != file.body) || (method == http.MethodHead && w.Body.Len() != 0) {
				t.Errorf("%s %s returned %d %q", method, file.path, w.Code, w.Body.String())
			}
		}
	}
	for target, want := range map[string]int{
		"/v1/export.json": http.StatusNoContent,
		"/acceptance":     http.StatusNotFound,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != want {
			t.Errorf("%s returned %d, want %d", target, w.Code, want)
		}
	}
}
