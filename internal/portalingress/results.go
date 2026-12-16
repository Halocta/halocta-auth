package portalingress

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	"halocta/internal/model"
	"halocta/internal/portalpage"
)

const (
	returnCookie   = "__Host-portal-return"
	returnLifetime = 15 * time.Minute
	confirmWindow  = 30 * time.Second
	maxAttempts    = 4096
)

// A browser handle only correlates the return with an earlier form. It cannot
// grant access, and contains no RADIUS data, gateway token or credentials.
type controllerResults struct {
	sources  map[string]*resultSource
	mu       sync.Mutex
	attempts map[string]*loginAttempt
	order    [maxAttempts]string
	next     int
}

type loginAttempt struct {
	source            *resultSource
	ip, mac           string
	issued            time.Time
	mu                sync.Mutex
	returned, matched time.Time
}

func newControllerResults(controllers []Controller) (*controllerResults, error) {
	sources := make(map[string]*resultSource)
	seen := map[string]bool{}
	for _, c := range controllers {
		if c.ResultSocket == "" {
			continue
		}
		path := filepath.Clean(c.ResultSocket)
		if c.Vendor != "fortinet" || c.Bridge != nil || !filepath.IsAbs(path) || path != c.ResultSocket || path == "/" || seen[path] {
			return nil, errors.New("result_socket requires a distinct absolute socket path for each FortiGate gateway")
		}
		seen[path] = true
		sources[c.ID] = &resultSource{path: path}
	}
	if len(sources) == 0 {
		return nil, nil
	}
	return &controllerResults{sources: sources, attempts: make(map[string]*loginAttempt)}, nil
}

// Direct gateway mode only. A proxy's forwarding headers and the query string
// are not sources of truth for the client's IP.
func directPeer(r *http.Request) string {
	addr, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil || !addr.Addr().Unmap().Is4() || !addr.Addr().Unmap().IsGlobalUnicast() {
		return ""
	}
	return addr.Addr().Unmap().String()
}

func (s *controllerResults) begin(w http.ResponseWriter, r *http.Request, id string, q url.Values) {
	if s == nil || r.Method != http.MethodGet {
		return
	}
	cookie := &http.Cookie{Name: returnCookie, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteLaxMode, MaxAge: -1}
	previous, _ := r.Cookie(returnCookie)
	peer, mac := directPeer(r), model.RadioMAC(q.Get("usermac"))
	source := s.sources[id]
	if source != nil && peer != "" && q.Has("post") && len(q["userip"]) == 1 && q.Get("userip") == peer &&
		len(q["usermac"]) == 1 && mac != "" && mac != "00:00:00:00:00:00" {
		cookie.Value, cookie.MaxAge = rand.Text(), int(returnLifetime/time.Second)
	}
	if previous == nil && cookie.Value == "" {
		return
	}
	s.mu.Lock()
	if previous != nil {
		delete(s.attempts, previous.Value)
	}
	if cookie.Value != "" {
		delete(s.attempts, s.order[s.next])
		s.order[s.next] = cookie.Value
		s.next = (s.next + 1) % maxAttempts
		s.attempts[cookie.Value] = &loginAttempt{source: source, ip: peer, mac: mac, issued: time.Now()}
	}
	s.mu.Unlock()
	http.SetCookie(w, cookie)
}

func (s *controllerResults) lookup(r *http.Request) *portalpage.NetworkResult {
	if s == nil {
		return nil
	}
	unknown := &portalpage.NetworkResult{Status: "unknown"}
	cookies := r.CookiesNamed(returnCookie)
	if len(cookies) != 1 || r.Method != http.MethodGet {
		return unknown
	}
	s.mu.Lock()
	a := s.attempts[cookies[0].Value]
	s.mu.Unlock()
	if a == nil || a.ip != directPeer(r) || time.Since(a.issued) >= returnLifetime {
		return unknown
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.returned.IsZero() {
		a.returned = time.Now()
	}
	events := a.source.read()
	return a.resolve(events, time.Now())
}

type networkEvent struct {
	At        time.Time `json:"at"`
	Status    string    `json:"status"`
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	Account   string    `json:"account"`
	StartedAt time.Time `json:"started_at"`
	Timeout   uint32    `json:"timeout"`
}

// A local provider returns the latest decisions for one configured NAS. No
// browser-controlled data travels to the provider, even on a forged redirect.
type resultSource struct {
	path   string
	mu     sync.Mutex
	last   time.Time
	events []networkEvent
}

func (s *resultSource) read() []networkEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.last) < time.Second {
		return s.events
	}
	s.events = nil
	defer func() { s.last = time.Now() }()
	const wait = 2 * time.Second
	conn, err := net.DialTimeout("unix", s.path, wait)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if conn.SetDeadline(time.Now().Add(wait)) != nil {
		return nil
	}
	const limit = 256 << 10
	data, err := io.ReadAll(io.LimitReader(conn, limit+1))
	var events []networkEvent
	if err != nil || len(data) > limit || json.Unmarshal(data, &events) != nil || len(events) > 256 {
		return nil
	}
	s.events = events
	return events
}

func (a *loginAttempt) resolve(events []networkEvent, now time.Time) *portalpage.NetworkResult {
	// Never attach a later re-login to a previous result page.
	until := a.returned.Add(confirmWindow)
	var found networkEvent
	ambiguous := false
	for _, e := range events {
		if e.MAC != a.mac || e.At.Before(a.issued) || e.At.After(now) || e.At.After(until) ||
			(!a.matched.IsZero() && !a.matched.Equal(e.At)) || e.At.Before(found.At) {
			continue
		}
		if e.At.Equal(found.At) {
			ambiguous = ambiguous || e != found
			continue
		}
		found = e
		ambiguous = false
	}
	if ambiguous {
		// Ordering between decisions with identical timestamps is undefined.
		// Keep waiting for consistent evidence, without exposing an account.
		found = networkEvent{}
	}
	if found.Status == "failed" && (found.IP == "" || found.IP == a.ip) {
		a.matched = found.At
		return &portalpage.NetworkResult{Status: "failed"}
	}
	if found.IP == a.ip && (found.Status == "expired" || found.Status == "success") &&
		!found.StartedAt.Before(found.At) && !found.StartedAt.After(now) && found.StartedAt.Sub(found.At) <= 5*time.Second {
		a.matched = found.At
		if found.Status == "expired" {
			return &portalpage.NetworkResult{Status: "expired"}
		}
		const format = "01-02 15:04:05"
		result := &portalpage.NetworkResult{Status: "success", Account: found.Account, StartedAt: found.StartedAt.Local().Format(format), Refresh: true}
		if found.Timeout > 0 {
			expires := found.StartedAt.Add(time.Duration(found.Timeout) * time.Second)
			if !expires.After(now) {
				return &portalpage.NetworkResult{Status: "expired"}
			}
			result.ExpiresAt = expires.Local().Format(format)
			result.RemainingSeconds = int((expires.Sub(now) + time.Second - 1) / time.Second)
		}
		return result
	}
	if now.Before(until) {
		return &portalpage.NetworkResult{Status: "pending", Refresh: true}
	}
	return &portalpage.NetworkResult{Status: "unavailable"}
}
