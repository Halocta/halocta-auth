// node-agent is the one process at a site that talks to the management
// node (docs/design-distributed.md). It
//
//   - enrolls the node once, trading an enrollment token for a node token;
//   - fetches the site's configuration over outbound HTTPS, keeps the last
//     snapshot on disk, and serves it to the protocol services on this
//     machine — so a site authenticates while cut off, and starts from the
//     disk when it is;
//   - forwards the events the services spool locally, deleting a segment
//     only once the management node has acknowledged it;
//   - reports a heartbeat: configuration version, queue depth, disk.
//
// The RADIUS service is FreeRADIUS beside an auth-sidecar (radius.go): the
// agent writes what FreeRADIUS reads — the devices and their shared
// secrets, from the snapshot — and starts the engine again when they
// change.
//
// It only ever connects out. The protocol services reach it on loopback:
//
//	tacacsd -config-url http://127.0.0.1:8482/v1/local/config -spool-dir /var/lib/halocta/spool
//
// With -supervise the agent runs those services itself and keeps them
// running, which is how a site is one command to deploy.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"halocta/internal/freeradius"
	"halocta/internal/model"
	"halocta/internal/spool"
)

var version = "dev" // Set by the offline release build.

// kinds are the event kinds the protocol services spool.
var kinds = []string{spool.KindAcct, spool.KindAuthn, spool.KindAuthz, spool.KindRadiusAcct, spool.KindRadiusAuthn, spool.KindRadiusAuthz, spool.KindDHCPObservation}

func main() {
	management := flag.String("management", os.Getenv("HALOCTA_MANAGEMENT_URL"),
		"base URL of the management node, e.g. https://mgmt.example:8480")
	stateDir := flag.String("state-dir", envOr("HALOCTA_STATE_DIR", "/var/lib/halocta-node"),
		"directory for this node's credential and configuration snapshot")
	enrollToken := flag.String("enroll-token", os.Getenv("HALOCTA_ENROLL_TOKEN"), "one-time enrollment token (the first start only)")
	spoolDir := flag.String("spool-dir", envOr("HALOCTA_SPOOL_DIR", "/var/lib/halocta/spool"),
		"directory of the local event queue the protocol services write")
	listen := flag.String("listen", envOr("HALOCTA_LISTEN", "127.0.0.1:8482"), "local endpoint for the protocol services; loopback only")
	services := flag.String("services", envOr("HALOCTA_SERVICES", "tacacs"), "comma-separated protocol services on this node: tacacs, radius")
	supervise := flag.Bool("supervise", os.Getenv("HALOCTA_SUPERVISE") == "1",
		"run this node's protocol services (-services) and keep them running")
	tacacsListen := flag.String("tacacs-listen", envOr("HALOCTA_TACACS_LISTEN", ":49"),
		"where the TACACS+ service listens when the agent runs it")
	tacacsDiag := flag.String("tacacs-diag", envOr("HALOCTA_TACACS_DIAG", "127.0.0.1:14999"),
		"the TACACS+ service's diagnostics endpoint, which the agent asks how it is doing; loopback only")
	binDir := flag.String("bin-dir", os.Getenv("HALOCTA_BIN_DIR"),
		"directory of the services' programs when the agent runs them; default next to the agent, else on the path")
	// The RADIUS service: FreeRADIUS beside an auth-sidecar.
	radiusBinary := flag.String("radius-binary", envOr("HALOCTA_RADIUS_BINARY", "freeradius"), "FreeRADIUS's program")
	radiusDir := flag.String("radius-dir", envOr("HALOCTA_RADIUS_DIR", "/var/lib/halocta/radius"),
		"directory of what the agent writes for FreeRADIUS: its clients, the files its configuration points at, the server certificate")
	crlDir := flag.String("radius-crl-dir", os.Getenv("HALOCTA_RADIUS_CRL_DIR"), "directory with client and machine OpenSSL-hashed CRL subdirectories for strict EAP-TLS validation")
	radiusConfig := flag.String("radius-config", envOr("HALOCTA_RADIUS_CONFIG", "/etc/freeradius"),
		"FreeRADIUS's configuration directory; it has to lead to the files the agent writes")
	radiusUser := flag.String("radius-user", envOr("HALOCTA_RADIUS_USER", "freerad"),
		"the user FreeRADIUS drops to once it has read its configuration; it has to be able to read the server key")
	sidecarListen := flag.String("sidecar-listen", envOr("HALOCTA_SIDECAR_LISTEN", "127.0.0.1:8481"),
		"where the auth-sidecar listens for FreeRADIUS; loopback only")
	sidecarDiag := flag.String("sidecar-diag", envOr("HALOCTA_SIDECAR_DIAG", "127.0.0.1:14998"),
		"the auth-sidecar's diagnostics endpoint, which the agent asks how the RADIUS service is doing; loopback only")
	caFile := flag.String("ca", os.Getenv("HALOCTA_CA"), "CA bundle the management node's certificate is signed with")
	once := flag.Bool("check", false, "contact the management node once, report, and exit")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	if *crlDir != "" && !filepath.IsAbs(*crlDir) {
		logger.Error("-radius-crl-dir must be an absolute path")
		os.Exit(1)
	}
	if *management == "" {
		logger.Error("-management is required: the base URL of the management node")
		os.Exit(1)
	}
	managementURL, err := url.Parse(strings.TrimRight(*management, "/"))
	if err != nil || managementURL.Scheme == "" || managementURL.Host == "" {
		logger.Error("-management is not a URL", "value", *management)
		os.Exit(1)
	}
	// The snapshot holds password hashes and shared keys: it is served to
	// this machine only.
	if host, _, err := net.SplitHostPort(*listen); err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		logger.Error("-listen must be a loopback address: the snapshot is not served beyond this machine", "value", *listen)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// The diagnostics say how the site's sources are doing; they are for
	// this machine.
	for name, addr := range map[string]string{"-tacacs-diag": *tacacsDiag, "-sidecar-diag": *sidecarDiag, "-sidecar-listen": *sidecarListen} {
		if host, _, err := net.SplitHostPort(addr); err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
			logger.Error(name+" must be a loopback address", "value", addr)
			os.Exit(1)
		}
	}
	if *binDir == "" {
		if exe, err := os.Executable(); err == nil {
			*binDir = filepath.Dir(exe)
		}
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			logger.Error("read CA bundle", "err", err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			logger.Error("no certificates in the CA bundle", "file", *caFile)
			os.Exit(1)
		}
		tlsConfig.RootCAs = pool
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, MaxIdleConns: 4, IdleConnTimeout: 90 * time.Second}

	a := &agent{
		management: managementURL.String(),
		stateDir:   *stateDir,
		spoolDir:   *spoolDir,
		listen:     *listen,
		services:   parseServices(*services),

		tacacsListen: *tacacsListen,
		tacacsDiag:   *tacacsDiag,
		binDir:       *binDir,

		radiusBinary:  *radiusBinary,
		radiusDir:     *radiusDir,
		radiusConfig:  *radiusConfig,
		radiusUser:    *radiusUser,
		radiusCRLDir:  *crlDir,
		sidecarListen: *sidecarListen,
		sidecarDiag:   *sidecarDiag,
		restart:       make(chan string, 1),
		reports:       map[string]*serviceReport{},
		log:           logger,
		// The configuration poll holds a request open for 30 s.
		pollClient:  &http.Client{Transport: transport, Timeout: 50 * time.Second},
		client:      &http.Client{Transport: transport, Timeout: 10 * time.Second},
		kinds:       kinds,
		supervising: *supervise,
		gaps:        map[string]gap{},
		now:         time.Now,
	}
	if err := os.MkdirAll(a.stateDir, 0o700); err != nil {
		logger.Error("state directory", "err", err)
		os.Exit(1)
	}

	if err := a.loadState(); err != nil {
		logger.Error("state", "err", err)
		os.Exit(1)
	}
	if a.state.NodeToken == "" {
		if *enrollToken == "" {
			logger.Error("this node is not enrolled: pass -enroll-token with the token the management node issued for it")
			os.Exit(1)
		}
		if err := a.enrollUntilRefused(ctx, *enrollToken); err != nil {
			logger.Error("enrollment failed: the management node refused the token; register the node again for a new one", "err", err)
			os.Exit(1)
		}
		logger.Info("node enrolled", "node", a.state.NodeID, "site", a.state.Site, "management", a.management)
	} else {
		logger.Info("node", "node", a.state.NodeID, "site", a.state.Site, "management", a.management)
	}

	// Only a supervised service owns these listeners. A diagnostic -once invocation
	// must never consume a service change or advertise control of them.
	if *supervise && !*once {
		a.restartForServices = stop
	}
	if *once {
		// A check takes no local endpoint: it must also work next to the
		// agent that is being checked.
		a.refresh(ctx)
		a.report(ctx)
		a.forward(ctx)
		return
	}

	// The local endpoint comes up first: the protocol services may already
	// be asking for the configuration that is on disk.
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		logger.Error("local endpoint", "addr", *listen, "err", err)
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/local/config", a.serveConfig)
	mux.HandleFunc("POST /v1/local/portal-grant", a.servePortalGrant)
	mux.HandleFunc("POST /v1/local/guest-sessions", a.serveGuestSessions)
	mux.HandleFunc("POST /v1/local/wireless-lease", func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			http.Error(w, "loopback required", 403)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil {
			http.Error(w, "invalid wireless lease", 400)
			return
		}
		raw, err := a.post(r.Context(), a.client, "/v1/node/wireless-lease", "", body)
		if err != nil {
			http.Error(w, "wireless quota unavailable", 503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	mux.HandleFunc("GET /v1/local/status", a.serveStatus)
	go func() {
		if err := http.Serve(ln, mux); err != nil {
			logger.Error("local endpoint stopped", "err", err)
			os.Exit(1)
		}
	}()
	logger.Info("serving the local snapshot", "addr", *listen, "version", a.version())

	if a.runsRadius() {
		if err := a.prepareRadius(); err != nil {
			logger.Error("the RADIUS service: " + err.Error())
			os.Exit(1)
		}
	}

	// Everything the node does runs until the process is stopped.
	go a.runConfig(ctx)
	go a.runHeartbeat(ctx)
	go a.runForward(ctx)
	go a.runServiceHealth(ctx)
	if a.runsRadius() {
		go a.runRadiusCommands(ctx)
		go a.runADMembers(ctx)
	}
	if *supervise {
		dhcpCtx, cancelDHCP := context.WithCancel(ctx)
		dhcpDone := make(chan struct{})
		go func() { defer close(dhcpDone); a.runDHCP(dhcpCtx) }()
		// The services run under the agent, and it ends them.
		names := a.nodeServices()
		if len(names) == 0 && a.state.ServiceRevision > 0 {
			// Keep control, heartbeats and buffered events available while both protocols are off.
			<-ctx.Done()
		} else if err := a.supervise(ctx, names); err != nil {
			logger.Error("services", "err", err)
			cancelDHCP()
			<-dhcpDone
			os.Exit(1)
		}
		cancelDHCP()
		<-dhcpDone
		a.mu.Lock()
		reconfigure := a.serviceRestartPending
		a.mu.Unlock()
		if reconfigure {
			os.Exit(75)
		} // systemd and the site container restart the agent with the persisted assignment.
		logger.Info("stopped: the services are ended")
		return
	}
	<-ctx.Done()
	logger.Info("stopped")
}

// nodeServices are the protocol services this node runs: the ones the
// management node registered for it, else the ones asked for.
func (a *agent) nodeServices() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.state.ServiceRevision > 0 || len(a.state.Services) > 0 {
		return a.state.Services
	}
	return a.services
}

// envOr reads a setting from the environment, falling back to a default.
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func parseServices(s string) []string {
	var out []string
	for _, svc := range strings.Split(s, ",") {
		if svc = strings.TrimSpace(svc); svc == "tacacs" || svc == "radius" {
			out = append(out, svc)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// nodeState is what the node keeps about itself between runs.
type nodeState struct {
	Management      string   `json:"management_url"`
	NodeID          string   `json:"node_id"`
	Site            string   `json:"site"`
	Name            string   `json:"name,omitempty"`
	Services        []string `json:"services"`
	ServiceRevision int64    `json:"service_revision,omitempty"`
	NodeToken       string   `json:"node_token"`
}

// gap is a kind the management node refuses because events are missing.
type gap struct {
	Acked int64 `json:"acked"`
	Next  int64 `json:"next"`
}

type agent struct {
	management string
	stateDir   string
	spoolDir   string
	listen     string // the local endpoint, for the protocol services
	services   []string

	// Running the services (-supervise).
	tacacsListen string
	tacacsDiag   string // the TACACS+ service's diagnostics, on this machine
	binDir       string // their programs; empty = on the path
	// The RADIUS service (radius.go, supervise.go).
	radiusBinary          string
	radiusDir             string
	radiusCRLDir          string
	radiusConfig          string
	radiusUser            string
	radiusGid             int // the group FreeRADIUS reads the files as
	sidecarListen         string
	sidecarDiag           string
	restart               chan string  // a service whose engine is to be started again
	check                 func() error // stands in for FreeRADIUS's check of its configuration, in tests
	supervising           bool         // the services run under this agent
	restartForServices    context.CancelFunc
	serviceRestartPending bool
	selectionMu           sync.Mutex
	selectionFailed       int64

	// What the services last said about themselves, by service.
	reports map[string]*serviceReport

	enrollRetry time.Duration // between tries to enroll; 0 = enrollRetryEvery
	log         *slog.Logger
	pollClient  *http.Client
	client      *http.Client
	kinds       []string
	now         func() time.Time

	mu         sync.Mutex
	state      nodeState
	snapshotAt time.Time // when the snapshot on disk was issued
	contactAt  time.Time // when the management node last answered
	fetches    int       // snapshots written
	gaps       map[string]gap
	engines    map[string]engine // by service: whether its engine was running, and since when
	// radiusIssue is why FreeRADIUS is not serving the clients as the
	// management node has them; "" when it is.
	radiusIssue     string
	radiusMu        sync.Mutex // serializes FreeRADIUS configuration checks and changes
	radiusCertIssue string
	dhcpLeases      *model.DHCPLeaseSnapshot
	dhcpReport      *serviceStatus
}

const (
	stateFile        = "node.json"
	snapshotFile     = "snapshot.json"
	previousFile     = "snapshot.prev.json"
	pollWait         = "30" // seconds a configuration request is held open
	heartbeatEvery   = 30 * time.Second
	forwardEvery     = time.Second
	gapRetryEvery    = 30 * time.Second
	eventBatch       = 500
	enrollRetryEvery = 5 * time.Second
	// While the management node cannot be reached, say so once a minute,
	// not with every try.
	enrollRetryLogEvery = 12
)

func (a *agent) loadState() error {
	raw, err := os.ReadFile(filepath.Join(a.stateDir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(raw, &a.state); err != nil {
		return fmt.Errorf("%s: %w", stateFile, err)
	}
	if a.state.NodeToken != "" {
		a.management = a.state.Management
	}
	return nil
}

func (a *agent) saveState() error {
	raw, err := json.MarshalIndent(a.state, "", "  ")
	if err != nil {
		return err
	}
	return writeDurable(filepath.Join(a.stateDir, stateFile), raw)
}

// writeDurable writes a file so that it is either the old content or the
// new one after a crash, never a mix: a temporary file, fsync, rename,
// fsync of the directory.
func writeDurable(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// enroll trades the one-time enrollment token for the node token, which
// is kept on disk from then on.
func (a *agent) enroll(ctx context.Context, token string) error {
	body, _ := json.Marshal(map[string]any{
		"enroll_token": token, "services": a.services, "version": version,
	})
	raw, err := a.post(ctx, a.client, "/v1/node/enroll", "", body)
	if err != nil {
		return err
	}
	var out struct {
		NodeID    string   `json:"node_id"`
		Site      string   `json:"site"`
		Name      string   `json:"name"`
		Services  []string `json:"services"`
		NodeToken string   `json:"node_token"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.NodeToken == "" || out.NodeID == "" {
		return fmt.Errorf("the management node did not issue a node token: %s", raw)
	}
	a.state = nodeState{
		Management: a.management, NodeID: out.NodeID, Site: out.Site, Name: out.Name,
		Services: out.Services, NodeToken: out.NodeToken,
	}
	if a.state.Services == nil {
		a.state.Services = a.services
	}
	return a.saveState()
}

// enrollUntilRefused trades the enrollment token for the node token,
// trying again while the management node cannot be reached. A site machine
// often comes up before its network does, and the management node not
// being there yet is no reason to give up; its refusing the token is —
// that takes a person, and a new token. It answers the refusal.
func (a *agent) enrollUntilRefused(ctx context.Context, token string) error {
	retry := a.enrollRetry
	if retry <= 0 {
		retry = enrollRetryEvery
	}
	for attempt := 0; ; attempt++ {
		err := a.enroll(ctx, token)
		if err == nil {
			return nil
		}
		if e := refused(err); e != nil && e.code >= 400 && e.code < 500 {
			return err
		}
		if ctx.Err() != nil {
			return err
		}
		if attempt%enrollRetryLogEvery == 0 {
			a.log.Warn("cannot reach the management node to enroll; trying again", "err", err)
		}
		if !sleepContext(ctx, retry) {
			return ctx.Err()
		}
	}
}

const (
	portalGrantPath   = "/v1/node/portal-grant"
	guestSessionsPath = "/v1/node/guest-sessions"
)

func (a *agent) servePortalGrant(w http.ResponseWriter, r *http.Request) {
	a.forwardPortalRequest(w, r, portalGrantPath, 8192)
}

func (a *agent) serveGuestSessions(w http.ResponseWriter, r *http.Request) {
	a.forwardPortalRequest(w, r, guestSessionsPath, 8<<20)
}

// The local RADIUS service asks the agent to use its node identity.
// Keep credentials here, reject browser requests and forward no caller headers.
func (a *agent) forwardPortalRequest(w http.ResponseWriter, r *http.Request, path string, limit int64) {
	w.Header().Set("Cache-Control", "no-store")
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || !net.ParseIP(host).IsLoopback() || len(r.Header.Values("Origin")) != 0 || !a.runsRadius() {
		http.Error(w, "local RADIUS service required", http.StatusForbidden)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength > limit {
		http.Error(w, "invalid portal request", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || !json.Valid(body) {
		http.Error(w, "invalid portal request", http.StatusBadRequest)
		return
	}
	client := &http.Client{Transport: a.client.Transport, Timeout: a.client.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	raw, err := a.post(r.Context(), client, path, "", body)
	if path == guestSessionsPath {
		// Only relay the acknowledgement, never an upstream response containing
		// session information. Failed reports are replaced by the next snapshot.
		var ack struct {
			OK bool `json:"ok"`
		}
		if err != nil || json.Unmarshal(raw, &ack) != nil || !ack.OK {
			http.Error(w, "guest session reporting unavailable", http.StatusServiceUnavailable)
			return
		}
		raw = []byte(`{"ok":true}`)
	} else if err != nil || !json.Valid(raw) {
		http.Error(w, "portal grant service unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// post sends a JSON request with the node's token and returns the body
// of a 2xx answer. A non-2xx answer is an error carrying its status and
// body, so the caller can tell a refusal from an outage.
func (a *agent) post(ctx context.Context, c *http.Client, path, query string, body []byte) ([]byte, error) {
	return a.send(ctx, c, http.MethodPost, path, query, body)
}

func (a *agent) send(ctx context.Context, c *http.Client, method, path, query string, body []byte) ([]byte, error) {
	target := a.management + path
	if query != "" {
		target += "?" + query
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.state.NodeToken)
	if strings.HasPrefix(path, "/v1/node/commands/") {
		req.Close = true
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limit := int64(256 << 20)
	portalRequest := path == portalGrantPath || path == guestSessionsPath
	if portalRequest {
		limit = (16 << 10) + 1
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	if err != nil {
		return nil, err
	}
	if portalRequest && int64(len(raw)) >= limit {
		return nil, errors.New("portal response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 || (path == guestSessionsPath && resp.StatusCode != http.StatusOK) {
		return raw, &statusError{code: resp.StatusCode, status: resp.Status, body: raw}
	}
	return raw, nil
}

// statusError is an answer the management node refused.
type statusError struct {
	code   int
	status string
	body   []byte
}

func (e *statusError) Error() string {
	return fmt.Sprintf("management node answered %s: %s", e.status, strings.TrimSpace(string(e.body)))
}

func refused(err error) *statusError {
	var e *statusError
	if errors.As(err, &e) {
		return e
	}
	return nil
}

// snapshotEnvelope is what the management node sends and the local
// endpoint serves.
type snapshotEnvelope struct {
	Version int64        `json:"version"`
	Site    string       `json:"site"`
	Changed bool         `json:"changed,omitempty"`
	Config  model.Config `json:"config"`
}

func (a *agent) version() int64 {
	raw, err := os.ReadFile(filepath.Join(a.stateDir, snapshotFile))
	if err != nil {
		return 0
	}
	var env snapshotEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return 0
	}
	return env.Version
}

// runConfig keeps the snapshot on disk current: each request carries the
// version held and is held open until that changes, so a connected node
// learns of a change within seconds.
func (a *agent) runConfig(ctx context.Context) {
	for ctx.Err() == nil {
		began := a.now()
		answered := a.refresh(ctx)
		switch pause := a.now().Sub(began); {
		case !answered:
			// The management node is unreachable (or refused the node).
			// Ask again shortly; the snapshot on disk keeps being served.
			if !sleepContext(ctx, 3*time.Second) {
				return
			}
		case pause < 500*time.Millisecond:
			// Answered at once with nothing new: something between the
			// node and the management node does not hold requests open.
			// Do not ask again in a tight loop.
			if !sleepContext(ctx, 500*time.Millisecond) {
				return
			}
		}
	}
}

// refresh fetches the configuration once. It reports whether the request
// was held open — i.e. the management node was reached.
func (a *agent) refresh(ctx context.Context) bool {
	if a.state.NodeToken == "" {
		return false
	}
	raw, err := a.send(ctx, a.pollClient, http.MethodGet, "/v1/node/config",
		fmt.Sprintf("version=%d&wait=%s", a.version(), pollWait), nil)
	if err != nil {
		if e := refused(err); e != nil && (e.code == 401 || e.code == 403) {
			a.log.Error("the management node refused this node's token (revoked?)", "err", err)
		} else {
			a.log.Warn("cannot reach the management node; serving the snapshot on disk", "err", err)
		}
		return false
	}
	var env snapshotEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		a.log.Error("configuration snapshot does not read", "err", err)
		return true
	}
	a.mu.Lock()
	a.contactAt = a.now()
	a.mu.Unlock()
	if !env.Changed {
		return true
	}
	if err := a.store(raw, env.Version); err != nil {
		a.log.Error("could not write the configuration snapshot", "err", err)
		return true
	}
	a.log.Info("configuration snapshot updated", "version", env.Version, "site", env.Site)
	if a.runsRadius() {
		a.applyRadius(raw, a.supervising)
	}
	// Let the management node know at once, rather than at the next
	// heartbeat, that the node runs this version now.
	a.report(ctx)
	return true
}

// store puts a new snapshot on disk, keeping the one before it: a node
// whose newest snapshot will not read falls back to it.
func (a *agent) store(raw []byte, v int64) error {
	path := filepath.Join(a.stateDir, snapshotFile)
	if old, err := os.ReadFile(path); err == nil && len(old) > 0 {
		if err := writeDurable(filepath.Join(a.stateDir, previousFile), old); err != nil {
			return err
		}
	}
	if err := writeDurable(path, raw); err != nil {
		return err
	}
	a.mu.Lock()
	a.snapshotAt = a.now()
	a.fetches++
	a.mu.Unlock()
	return nil
}

// runHeartbeat reports the node's state.
func (a *agent) runHeartbeat(ctx context.Context) {
	beat := func() {
		config := a.report(ctx)
		if config != nil && a.runsRadius() {
			a.reconcileRadiusCertificate(ctx, *config)
		}
	}
	beat()
	t := time.NewTicker(heartbeatEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			beat()
		}
	}
}

func (a *agent) report(ctx context.Context) *freeradius.CertificateConfig {
	st := a.status()
	body, _ := json.Marshal(st)
	raw, err := a.post(ctx, a.client, "/v1/node/heartbeat", "", body)
	if err != nil {
		if e := refused(err); e != nil && (e.code == 401 || e.code == 403) {
			a.log.Error("the management node refused this node's token (revoked?)", "err", err)
		}
		return nil
	}
	var answer struct {
		EAP             *freeradius.CertificateConfig `json:"radius_eap"`
		ServiceRevision int64                         `json:"service_revision"`
		Services        []string                      `json:"services"`
	}
	if json.Unmarshal(raw, &answer) == nil && a.restartForServices != nil && answer.ServiceRevision > 0 {
		if err := a.applyServiceSelection(answer.ServiceRevision, answer.Services); err != nil {
			a.log.Error("could not apply protocol selection", "err", err)
		}
	}
	return answer.EAP
}

// Persist the next selection before shutting down. The current status continues to
// describe the running agent until its replacement reports the new revision.
func (a *agent) applyServiceSelection(revision int64, services []string) (result error) {
	a.selectionMu.Lock()
	defer a.selectionMu.Unlock()
	defer func() {
		if result != nil {
			a.mu.Lock()
			a.selectionFailed = revision
			a.mu.Unlock()
		}
	}()
	if services == nil || len(services) > 2 {
		return errors.New("invalid protocol selection")
	}
	for i, name := range services {
		if (name != "radius" && name != "tacacs") || slices.Contains(services[:i], name) {
			return errors.New("invalid protocol selection")
		}
	}
	if revision <= a.state.ServiceRevision || a.serviceRestartPending {
		return nil
	}
	// Validate a new protocol before replacing the configuration of a working agent.
	active := a.nodeServices()
	for _, name := range services {
		if slices.Contains(active, name) {
			continue
		}
		for _, proc := range protocolServices[name].procs {
			if _, err := a.serviceBinary(proc.name); err != nil {
				return err
			}
		}
		if name == "radius" {
			if err := a.prepareRadius(); err != nil {
				return err
			}
		}
	}
	next := a.state
	next.Services, next.ServiceRevision = services, revision
	raw, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = writeDurable(filepath.Join(a.stateDir, stateFile), raw); err != nil {
		return err
	}
	a.mu.Lock()
	a.serviceRestartPending = true
	a.mu.Unlock()
	a.restartForServices()
	return nil
}

// status is what the heartbeat carries.
type nodeStatus struct {
	DHCPLeases                 *model.DHCPLeaseSnapshot      `json:"dhcp_leases,omitempty"`
	NetworkInterfaces          *[]model.NodeNetworkInterface `json:"network_interfaces,omitempty"`
	NetworkInterfacesTruncated bool                          `json:"network_interfaces_truncated,omitempty"`
	ConfigVersion              int64                         `json:"config_version"`
	SnapshotAge                int64                         `json:"snapshot_age_s"` // since the management node last answered; -1 never
	Version                    string                        `json:"version"`
	Services                   []string                      `json:"services"`
	Queue                      map[string]int                `json:"queue"` // events waiting, per kind
	DiskUsed                   int                           `json:"disk_used_pct"`
	// ServiceStatus is how each protocol service of this node is doing,
	// as it told the agent.
	ServiceStatus map[string]serviceStatus `json:"service_status,omitempty"`
	Details       map[string]any           `json:"details,omitempty"`
}

func (a *agent) status() nodeStatus {
	a.mu.Lock()
	contact := a.contactAt
	selectionFailed := a.selectionFailed
	gaps := make(map[string]gap, len(a.gaps))
	for k, g := range a.gaps {
		gaps[k] = g
	}
	reports := make(map[string]*serviceReport, len(a.reports))
	for k, rep := range a.reports {
		reports[k] = rep
	}
	a.mu.Unlock()
	st := nodeStatus{
		ConfigVersion: a.version(), SnapshotAge: -1, Version: version,
		Services: a.nodeServices(), Queue: map[string]int{}, DiskUsed: diskUsed(a.stateDir),
	}
	st.NetworkInterfaces, st.NetworkInterfacesTruncated = networkInterfaces()
	if !contact.IsZero() {
		st.SnapshotAge = int64(a.now().Sub(contact).Round(time.Second) / time.Second)
	}
	for _, kind := range a.kinds {
		records, _, err := spool.PendingDir(a.spoolDir, kind)
		if err != nil {
			a.log.Warn("queue", "kind", kind, "err", err)
		}
		st.Queue[kind] = int(records)
	}
	for name, rep := range reports {
		age := int64(-1) // never answered
		if !rep.at.IsZero() {
			age = int64(a.now().Sub(rep.at).Round(time.Second) / time.Second)
		}
		if st.ServiceStatus == nil {
			st.ServiceStatus = map[string]serviceStatus{}
		}
		st.ServiceStatus[name] = serviceStatus{Portal: rep.answer.Portal, AccountingForward: rep.answer.AccountingForward, MFAVersion: rep.answer.MFAVersion, Reporting: rep.ok, ReportedSAgo: age, Sources: rep.answer.Sources}
	}
	a.mu.Lock()
	if a.dhcpReport != nil {
		if st.ServiceStatus == nil {
			st.ServiceStatus = map[string]serviceStatus{}
		}
		st.ServiceStatus["dhcp"] = *a.dhcpReport
		st.DHCPLeases = a.dhcpLeases
	}
	a.mu.Unlock()
	details := map[string]any{}
	if a.restartForServices != nil {
		details["service_control"] = true
		details["service_revision"] = a.state.ServiceRevision
		if selectionFailed > 0 {
			details["service_error_revision"] = selectionFailed
		}
	}
	if os.Getenv("HALOCTA_NATIVE_DOMAIN_MEMBERS") == "1" {
		details["native_domain_members"] = true
		if raw, err := os.ReadFile("/halocta/release-id"); err == nil {
			details["native_auto_update"] = true
			details["native_release"] = strings.TrimSpace(string(raw))
		}
	}
	if len(gaps) > 0 {
		details["gaps"] = gaps
	}
	if st.ConfigVersion == 0 {
		details["snapshot"] = "none on disk yet"
	}
	a.mu.Lock()
	issue := a.radiusIssue
	certIssue := a.radiusCertIssue
	a.mu.Unlock()
	if issue != "" {
		details["radius_clients"] = issue
	}
	if certIssue != "" {
		details["radius_certificate"] = certIssue
	}
	if len(details) > 0 {
		st.Details = details
	}
	return st
}

// runForward sends the queued events, oldest segment first, and removes a
// segment only once the management node has acknowledged all of it.
func (a *agent) runForward(ctx context.Context) {
	t := time.NewTicker(forwardEvery)
	defer t.Stop()
	lastGapTry := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		before := a.heldGaps()
		// Kinds held back by a gap are tried again now and then: an
		// administrator may have resynced the node.
		if a.now().Sub(lastGapTry) > gapRetryEvery {
			lastGapTry = a.now()
			a.mu.Lock()
			a.gaps = map[string]gap{}
			a.mu.Unlock()
		}
		if !a.forward(ctx) {
			// The management node is not answering. Each try already waited
			// for a timeout; ask again a second later, so the moment the
			// link returns the queue starts moving.
			if !sleepContext(ctx, time.Second) {
				return
			}
			continue
		}
		// A gap that appeared, or cleared, is news. The management node
		// shows it — and raises its alert — from the heartbeat, which must
		// not wait half a minute to tell it.
		if after := a.heldGaps(); !sameGaps(before, after) {
			go a.report(ctx)
		}
	}
}

// heldGaps copies the kinds the management node refuses, with what it
// acknowledged for each.
func (a *agent) heldGaps() map[string]gap {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]gap, len(a.gaps))
	for k, g := range a.gaps {
		out[k] = g
	}
	return out
}

func sameGaps(a, b map[string]gap) bool {
	if len(a) != len(b) {
		return false
	}
	for k, g := range a {
		if b[k] != g {
			return false
		}
	}
	return true
}

// forward sends what it can and reports whether the management node
// answered.
func (a *agent) forward(ctx context.Context) bool {
	for _, kind := range a.kinds {
		a.mu.Lock()
		held := a.gaps[kind]
		a.mu.Unlock()
		if held != (gap{}) {
			continue
		}
		segs, err := spool.Segments(a.spoolDir, kind)
		if err != nil {
			a.log.Warn("queue", "kind", kind, "err", err)
			continue
		}
		for _, seg := range segs {
			recs, err := spool.Read(seg)
			if err != nil {
				a.log.Error("queue segment does not read; leaving it for an administrator", "file", seg.Path, "err", err)
				break
			}
			ok := true
			for start := 0; start < len(recs); start += eventBatch {
				end := min(start+eventBatch, len(recs))
				body, _ := json.Marshal(map[string]any{"kind": kind, "events": recs[start:end]})
				raw, err := a.post(ctx, a.client, "/v1/node/events", "", body)
				if err != nil {
					ok = false
					if e := refused(err); e != nil && e.code == 409 {
						// Events before this segment are missing. The segment
						// stays; the heartbeat reports the gap.
						var out struct {
							Acked int64 `json:"acked"`
						}
						_ = json.Unmarshal(e.body, &out)
						a.log.Error("the management node is missing events before this segment; holding the kind back until an administrator resyncs this node",
							"kind", kind, "from", seg.First, "acknowledged", out.Acked)
						a.mu.Lock()
						a.gaps[kind] = gap{Acked: out.Acked, Next: seg.First}
						a.mu.Unlock()
						return true
					}
					if e := refused(err); e != nil && (e.code == 401 || e.code == 403) {
						a.log.Error("the management node refused this node's token (revoked?)", "err", err)
					} else {
						a.log.Warn("cannot forward events; they stay on disk", "kind", kind, "err", err)
					}
					break
				}
				var out struct {
					Acked int64 `json:"acked"`
				}
				if json.Unmarshal(raw, &out) != nil || out.Acked < recs[end-1].Seq {
					a.log.Error("the management node acknowledged less than it was sent", "kind", kind, "sent_through", recs[end-1].Seq, "acknowledged", out.Acked)
					ok = false
					break
				}
			}
			if !ok {
				return false
			}
			if err := spool.Remove(seg); err != nil {
				a.log.Error("could not remove an acknowledged segment; it will be resent and skipped", "file", seg.Path, "err", err)
			}
		}
	}
	return true
}

// serveConfig gives the protocol services the snapshot on disk.
func (a *agent) serveConfig(w http.ResponseWriter, r *http.Request) {
	raw, err := os.ReadFile(filepath.Join(a.stateDir, snapshotFile))
	if err != nil {
		http.Error(w, "no configuration snapshot yet", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (a *agent) serveStatus(w http.ResponseWriter, r *http.Request) {
	raw, _ := json.Marshal(a.status())
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}
