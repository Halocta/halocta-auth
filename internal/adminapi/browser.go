package adminapi

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

const browserCookie = "__Host-halocta_admin"
const browserHeader = "X-Halocta-Request"

// SetBrowserOrigin distinguishes sessions when two consoles share a DNS
// name on different ports. Browsers scope cookies to hosts, ignoring ports.
func (s *Server) SetBrowserOrigin(origin string) {
	s.cookieName = browserCookie
	if origin != "" {
		sum := sha256.Sum256([]byte(strings.TrimSuffix(origin, "/")))
		s.cookieName += "_" + hex.EncodeToString(sum[:8])
	}
}

func (s *Server) sessionToken(r *http.Request) (string, bool) {
	if auth := r.Header.Get("Authorization"); auth != "" {
		token, ok := strings.CutPrefix(auth, "Bearer ")
		if !ok {
			return "", false
		}
		return token, false
	}
	c, err := r.Cookie(s.cookieName)
	if err != nil {
		return "", false
	}
	return c.Value, true
}

// Browsers cannot send this custom header cross-origin without a successful
// CORS preflight. There are no cross-origin grants on the management API.
func browserWriteAllowed(r *http.Request) bool {
	return r.Header.Get(browserHeader) == "console" && r.Header.Get("Sec-Fetch-Site") != "cross-site"
}

func (s *Server) setBrowserCookie(w http.ResponseWriter, token string, expires time.Time) {
	c := http.Cookie{Name: s.cookieName, Value: token, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, Expires: expires}
	if token == "" {
		c.MaxAge = -1
	}
	http.SetCookie(w, &c)
}

func ResponseHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			h.Set("Cache-Control", "no-store")
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		} else {
			h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		}
		next.ServeHTTP(w, r)
	})
}
