package freeradius

import (
	"fmt"
	"os"
	"path/filepath"
)

// The names of the rendered files, as they go under the directory written to
// — the shape of FreeRADIUS's own configuration directory, so that the files
// can be linked into it.
const (
	ClientsFile = "clients.conf"
	// ServerKey and ServerCert are the EAP server's key and certificate, and
	// CACert the CA supplicants are to see signing it, inside the directory
	// the EAP module is given.
	ServerKey  = "server.key"
	ServerCert = "server.pem"
	CACert     = "ca.pem"
)

// File is one rendered file.
type File struct {
	Name string      // under the directory it is written to
	Mode os.FileMode // clients.conf holds every shared secret: 0600
	Body string
}

// Static renders what does not depend on the configuration: the bridges to
// the auth-sidecar at sidecarURI, and the virtual servers. certDir is the
// directory of the EAP server certificate; with detail, accounting records
// are also left in FreeRADIUS's own detail files.
//
// What does depend on the configuration is the clients (Clients): the device
// entries with their shared secrets.
func Static(sidecarURI, certDir string, detail, ttlsPAP bool, crlDir string) []File {
	return []File{
		{filepath.Join("mods-enabled", "rest"), 0o644, Rest(sidecarURI, "rest", "pap")},
		{filepath.Join("mods-enabled", "restmschap"), 0o644, Rest(sidecarURI, "restmschap", "mschapv2")},
		{filepath.Join("mods-enabled", "eap"), 0o644, EAP(certDir, ttlsPAP, crlDir)},
		{filepath.Join("sites-enabled", "default"), 0o644, Site(detail)},
		{filepath.Join("sites-enabled", "inner-tunnel"), 0o644, InnerTunnel()},
	}
}

// WriteIfChanged writes content to path unless the file already holds it, and
// says whether it changed the file. The file is written in place, so that one
// bind-mounted into a container (deploy/freeradius does that) is the file
// that changes.
func WriteIfChanged(path string, mode os.FileMode, content string) (bool, error) {
	if old, err := os.ReadFile(path); err == nil && string(old) == content {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}
