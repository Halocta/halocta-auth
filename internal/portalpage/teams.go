package portalpage

import (
	_ "embed"
	"net/http"
	"strings"

	"halocta/internal/brand"
)

//go:embed teams_scan.html
var teamsScanHTML string

var teamsScanPage = []byte(strings.Replace(teamsScanHTML, "/* halocta-theme.css */", brand.ThemeCSS, 1))

//go:embed teams_scan.js
var teamsScanScript []byte

// TeamsScanner serves the personal tab. Authentication still takes place
// on the site that issued the scanned ticket.
func TeamsScanner(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' https://res.cdn.office.net; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors https://teams.microsoft.com https://*.teams.microsoft.com https://*.cloud.microsoft")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(teamsScanPage)
}

func TeamsScannerScript(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	_, _ = w.Write(teamsScanScript)
}
