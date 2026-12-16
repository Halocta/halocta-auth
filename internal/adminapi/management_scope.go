package adminapi

import (
	"net/http"
	"slices"
	"strings"

	"halocta/internal/store"
)

// serveScopedAdmin runs after the action check, before dispatch, including
// requests proxied through /access/local. Client filters can only narrow scope.
func (s *Server) serveScopedAdmin(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	sites, portals, custom := customScope(r)
	if !custom {
		next(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if id := r.PathValue("site"); id != "" && !slices.Contains(sites, id) {
		writeErr(w, 404, "site not found")
		return
	}
	if filter := r.URL.Query().Get("site"); filter != "" && !slices.Contains(sites, filter) {
		writeErr(w, 403, "site not permitted")
		return
	}
	if strings.HasPrefix(r.URL.Path, "/v1/sessions/") && r.Pattern != "GET /v1/sessions/guests" {
		// Local Redis entries lack authoritative ownership. Delegation only
		// applies to site sessions checked in the database at enqueue time.
		if r.Method != http.MethodDelete || r.PathValue("protocol") != "radius" || !strings.HasPrefix(r.PathValue("id"), "site:") {
			writeErr(w, 403, "only managed site sessions are available")
			return
		}
	}
	if r.URL.Path == "/v1/sites" && r.Method == http.MethodGet {
		db := s.dist()
		if db == nil {
			writeErr(w, 501, "site inventory unavailable")
			return
		}
		all, err := db.ListSites(r.Context())
		if err != nil {
			writeErr(w, 500, "site inventory unavailable")
			return
		}
		allowed := make([]map[string]string, 0, len(sites))
		for _, site := range all {
			if slices.Contains(sites, site.Name) {
				allowed = append(allowed, map[string]string{"name": site.Name, "description": site.Description})
			}
		}
		writeJSON(w, 200, map[string]any{"sites": allowed})
		return
	}
	next(w, r.WithContext(store.WithManagementScope(r.Context(), sites, portals)))
}
