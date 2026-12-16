package sidecar

import (
	"net/http"

	"halocta/internal/portalpage"
)

// The personal tab can only open a live scanner ticket from this site.
// Passwords and OAuth callbacks are handled outside the Teams frame.
func (p *Portal) teamsRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /portal/teams", func(w http.ResponseWriter, r *http.Request) {
		if !p.availableOnOrigin(requestPortalOrigin(r), "teams") {
			http.NotFound(w, r)
			return
		}
		portalpage.TeamsScanner(w, r)
	})
	mux.HandleFunc("GET /portal/teams-scan.js", portalpage.TeamsScannerScript)
}
