package adminapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/template"
	"time"

	"halocta/internal/store"
)

//go:embed assets/install-native-node.sh
var nativeInstallerSource string
var nativeInstaller = template.Must(template.New("site-installer").Parse(nativeInstallerSource))
var publicOrigin = regexp.MustCompile(`^https://[a-zA-Z0-9.\[\]:-]+/?$`)

type NativeRelease struct{ Runtime, CA, Management string }
type installerFields struct {
	Node, Management, Services, Digest, CA, Token string
	Upgrade                                       bool
	PayloadLine                                   int
}

func nativeTrust(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var certificates bytes.Buffer
	for rest := bytes.TrimSpace(raw); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return "", errors.New("expected public CA certificates")
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" {
			return "", errors.New("invalid public CA bundle")
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !ca.IsCA {
			return "", errors.New("invalid CA certificate")
		}
		pem.Encode(&certificates, &pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})
		rest = bytes.TrimSpace(tail)
	}
	if certificates.Len() == 0 {
		return "", errors.New("empty CA bundle")
	}
	return certificates.String(), nil
}
func (s *Server) handleNativePackage(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, 403, "administrator role required")
		return
	}
	s.serveNativeInstaller(w, r, false)
}

// A fresh host can fetch only the installer for its own pending registration.
func (s *Server) fetchNativePackage(w http.ResponseWriter, r *http.Request) {
	s.serveNativeInstaller(w, r, true)
}

func (s *Server) serveNativeInstaller(w http.ResponseWriter, r *http.Request, fromNode bool) {
	db := s.dist()
	if db == nil {
		writeErr(w, 503, "node storage unavailable")
		return
	}
	var in struct {
		Token   string `json:"enroll_token"`
		Replace bool   `json:"replace"`
		Upgrade bool   `json:"upgrade"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, "invalid installer request")
		return
	}
	id := r.PathValue("id")
	if fromNode && (in.Replace || in.Upgrade) {
		writeErr(w, 403, "node cannot replace registration")
		return
	}
	if !distNameRE.MatchString(id) || (!in.Upgrade && ((in.Token != "") == in.Replace)) || (in.Upgrade && (in.Replace || in.Token != "" || !strings.HasSuffix(r.URL.Path, "/installer"))) {
		writeErr(w, 400, "supply the registration token or request its replacement")
		return
	}
	var node store.Node
	var err error
	if in.Upgrade {
		nodes, err := db.ListNodes(r.Context())
		if err != nil {
			writeErr(w, 500, "node lookup failed")
			return
		}
		index := slices.IndexFunc(nodes, func(n store.Node) bool { return n.ID == id && n.Enrolled && !n.Disabled })
		if index < 0 {
			writeErr(w, 409, "upgrade requires an active enrolled node")
			return
		}
		node = nodes[index]
	} else if !in.Replace {
		node, err = db.NodeByEnroll(r.Context(), tokenHash(in.Token))
		if errors.Is(err, store.ErrNotFound) || err == nil && node.ID != id {
			writeErr(w, 409, "registration is invalid, expired or already used")
			return
		}
		if err != nil {
			writeErr(w, 500, "node lookup failed")
			return
		}
	}
	release := s.NativeRelease
	origin, e := url.Parse(release.Management)
	if e != nil || !publicOrigin.MatchString(release.Management) || origin.Hostname() == "" {
		writeErr(w, 503, "management HTTPS origin unavailable")
		return
	}
	ca, e := nativeTrust(release.CA)
	if e != nil {
		writeErr(w, 503, "management trust chain unavailable")
		return
	}
	f, e := os.Open(release.Runtime)
	if e != nil {
		writeErr(w, 503, "native runtime not installed")
		return
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		writeErr(w, 503, "native runtime unavailable")
		return
	}
	hash := sha256.New()
	if _, e = io.Copy(hash, f); e != nil {
		writeErr(w, 503, "could not read native runtime")
		return
	}
	if _, e = f.Seek(0, 0); e != nil {
		writeErr(w, 503, "native runtime unavailable")
		return
	}
	if in.Replace {
		rotator, ok := db.(interface {
			ReplacePendingEnrollment(context.Context, string, string, time.Time) (store.Node, error)
		})
		if !ok {
			writeErr(w, 503, "registration storage unavailable")
			return
		}
		token, digest, e := newToken()
		if e != nil {
			writeErr(w, 500, "token generation failed")
			return
		}
		node, e = rotator.ReplacePendingEnrollment(r.Context(), id, digest, time.Now().Add(enrollTTL))
		if errors.Is(e, store.ErrNotFound) {
			writeErr(w, 409, "only a pending node may be reissued")
			return
		}
		if e != nil {
			writeErr(w, 500, "registration update failed")
			return
		}
		in.Token = token
	}
	if (len(node.Services) == 0 && !(in.Upgrade && node.ServiceRevision > 0)) || slices.ContainsFunc(node.Services, func(v string) bool { return v != "radius" && v != "tacacs" }) {
		writeErr(w, 409, "register the node with TACACS+ or RADIUS selected")
		return
	}
	fields := installerFields{Upgrade: in.Upgrade, Node: id, Management: strings.TrimRight(release.Management, "/"), CA: ca, Token: in.Token, Services: strings.Join(node.Services, ","), Digest: hex.EncodeToString(hash.Sum(nil))}
	w.Header().Set("Cache-Control", "private, no-store")
	if !fromNode && strings.HasSuffix(r.URL.Path, "/install-command") {
		// Both embedded values are restricted to shell-safe alphabets. The token
		// travels in the HTTPS request body, never in a URL or HTTP access log.
		body := fmt.Sprintf(`{"enroll_token":"%s"}`, in.Token)
		command := fmt.Sprintf(`(set -eu; umask 077; d=$(mktemp -d); trap 'rm -rf -- "$d"' EXIT; printf '%%s' '%s' | base64 -d > "$d/ca.crt"; printf '%%s' '%s' | curl -fsS --proto '=https' --cacert "$d/ca.crt" -H 'Content-Type: application/json' --data-binary @- '%s/v1/node/installers/%s' -o "$d/site.run"; if [ "$(id -u)" = 0 ]; then bash "$d/site.run"; else sudo bash "$d/site.run"; fi)`, base64.StdEncoding.EncodeToString([]byte(ca)), body, fields.Management, id)
		writeJSON(w, http.StatusOK, map[string]string{"command": command})
		return
	}
	var header bytes.Buffer
	fields.PayloadLine = strings.Count(nativeInstallerSource, "\n") + strings.Count(ca, "\n") + 1
	if e = nativeInstaller.Execute(&header, fields); e != nil {
		writeErr(w, 500, "installer generation failed")
		return
	}
	if !fromNode {
		s.audit(r, "node.installer", map[string]any{"node": id, "site": node.Site, "replaced": in.Replace, "upgrade": in.Upgrade})
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="halocta-%s-linux-amd64.run"`, id))
	w.Header().Set("Content-Length", strconv.FormatInt(int64(header.Len())+info.Size(), 10))
	if _, e = header.WriteTo(w); e == nil {
		_, e = io.Copy(w, f)
	}
	if e != nil {
		s.Log.Warn("node installer download interrupted", "node", id)
	}
}
