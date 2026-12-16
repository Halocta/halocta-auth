// Package brand holds the default product identity shared by the portals.
package brand

import (
	_ "embed"
	"encoding/base64"
)

const Auth = "Halocta Auth"

//go:embed assets/halocta.svg
var Mark string

//go:embed assets/halocta-theme.css
var ThemeCSS string

// DataURL is for standalone pages and previews served on different origins.
var DataURL = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(Mark))
