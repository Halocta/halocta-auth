package adminapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"halocta/internal/model"
)

// Registration details are live observations, never part of the accounting
// archive, public node health, or authorization. Three missed reports retire
// the entire node, including when nobody has the console open.
const guestReportTTL = 45 * time.Second

type guestObservation struct {
	model.GuestSessionReport
	node, site, hash string
	received         time.Time
}

type guestSessionCache struct {
	mu    sync.Mutex
	nodes map[string]*guestObservation
}

func (c *guestSessionCache) replace(o *guestObservation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.nodes == nil {
		c.nodes = make(map[string]*guestObservation)
	}
	c.nodes[o.node] = o
	id, at := o.node, o.received
	time.AfterFunc(guestReportTTL, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if current := c.nodes[id]; current != nil && current.received == at {
			delete(c.nodes, id)
		}
	})
}

func (c *guestSessionCache) recent(now time.Time, sites []string, scoped bool) []*guestObservation {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*guestObservation
	for _, o := range c.nodes {
		if now.Before(o.received.Add(guestReportTTL)) && (!scoped || slices.Contains(sites, o.site)) {
			out = append(out, o)
		}
	}
	return out
}

func (s *Server) nodeGuestSessions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	n := nodeOf(r)
	if n.Site == "" || n.ID == "" || !slices.Contains(n.Services, "radius") {
		writeErr(w, 403, "RADIUS service required")
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20))
	dec.DisallowUnknownFields()
	var report model.GuestSessionReport
	if r.URL.RawQuery != "" || dec.Decode(&report) != nil || dec.Decode(&struct{}{}) != io.EOF ||
		report.Version <= 0 || report.Sessions == nil || len(report.Sessions) > 4096 {
		writeErr(w, 400, "invalid guest session report")
		return
	}
	now := time.Now().UTC()
	for _, row := range report.Sessions {
		if !row.Valid(now) {
			writeErr(w, 400, "invalid guest session")
			return
		}
	}
	hash := tokenHash(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	s.guestSessions.replace(&guestObservation{report, n.ID, n.Site, hash, now})
	writeJSON(w, 200, map[string]bool{"ok": true})
}

type guestSessionView struct {
	model.GuestSession
	Site       string    `json:"site"`
	Node       string    `json:"node"`
	ReportedAt time.Time `json:"reported_at"`
}

type guestSessionScopeStore interface {
	GuestSessionScope(context.Context, []string) (model.PortalSettings, int64, map[string]string, error)
}

func (s *Server) listGuestSessions(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !hasPermission(r, "active-sessions.view") || !hasPermission(r, "portal.grants") {
		writeErr(w, 403, "guest session access denied")
		return
	}
	sites, portals, custom := customScope(r)
	reports := s.guestSessions.recent(time.Now(), sites, custom)
	hashes := make([]string, len(reports))
	for i, o := range reports {
		hashes[i] = o.hash
	}
	db, ok := s.Store.(guestSessionScopeStore)
	if !ok {
		writeErr(w, 503, "guest session scope unavailable")
		return
	}
	root, version, eligible, err := db.GuestSessionScope(r.Context(), hashes)
	if err != nil {
		writeErr(w, 503, "guest session scope unavailable")
		return
	}
	out := []guestSessionView{}
	count, truncated := 0, false
	now := time.Now().UTC()
	for _, o := range reports {
		if eligible[o.hash] != o.site || o.Version != version || !now.Before(o.received.Add(guestReportTTL)) {
			continue
		}
		count++
		truncated = truncated || o.Truncated
		for _, g := range o.Sessions {
			if !now.Before(g.ExpiresAt) {
				continue
			}
			p := root.ByPath(g.Portal)
			if p == nil || !p.OpenAt(now) {
				continue
			}
			if custom {
				scope := p.AppScope
				if p == &root {
					scope = "default"
				} else if !model.ValidPortalAppScope(scope) {
					continue
				}
				if !slices.Contains(portals, scope) {
					continue
				}
			}
			if len(out) >= 10000 {
				truncated = true
				break
			}
			out = append(out, guestSessionView{g, o.site, o.node, o.received})
		}
	}
	slices.SortFunc(out, func(a, b guestSessionView) int { return b.StartedAt.Compare(a.StartedAt) })
	writeJSON(w, 200, map[string]any{"sessions": out, "reporting_nodes": count, "truncated": truncated, "server_time": now})
}
