// Package adminapi implements the management REST API (docs/design.md
// sections 2.2 and 8.3): admin login with hashed bearer sessions, CRUD over
// users/devices/policies, and read-only views of the effective configuration
// and recent accounting. Every mutating call bumps config_versions in the
// same transaction, which the authentication daemons pick up through their
// version poll.
package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"halocta/internal/compliance"
	"halocta/internal/devmgmt"
	"halocta/internal/identity"
	"halocta/internal/maildelivery"
	"halocta/internal/model"
	"halocta/internal/policy"
	"halocta/internal/ratelimit"
	"halocta/internal/session"
	"halocta/internal/snapshot"
	"halocta/internal/store"
	"halocta/internal/syslog"
	"halocta/internal/tacacs"
	"halocta/internal/trial"
)

// AdminStore is everything the API needs from the configuration database.
// store.PG implements it against PostgreSQL; tests use an in-memory copy.
type AdminStore interface {
	LoadConfig(ctx context.Context) (model.Config, int64, error)
	// ConfigVersion returns the current config_versions value, read after
	// each write to feed the change notification.
	ConfigVersion(ctx context.Context) (int64, error)

	CreateUser(ctx context.Context, u model.User) error
	UpsertUser(ctx context.Context, u model.User) error
	DeleteUser(ctx context.Context, username string) error
	CreateDevice(ctx context.Context, d model.Device) error
	UpsertDevice(ctx context.Context, d model.Device) error
	DeleteDevice(ctx context.Context, name string) error
	UpsertPolicy(ctx context.Context, p model.Policy) error
	DeletePolicy(ctx context.Context, name string) error
	UpsertIdentitySource(ctx context.Context, src model.IdentitySource) error
	DeleteIdentitySource(ctx context.Context, name string) error
	UpsertCommandSet(ctx context.Context, cs model.CommandSet) error
	DeleteCommandSet(ctx context.Context, name string) error
	UpsertTacacsProfile(ctx context.Context, pr model.TacacsProfile) error
	DeleteTacacsProfile(ctx context.Context, name string) error
	UpsertRadiusProfile(ctx context.Context, pr model.RadiusProfile) error
	DeleteRadiusProfile(ctx context.Context, name string) error
	UpsertTimeRange(ctx context.Context, tr model.TimeRange) error
	DeleteTimeRange(ctx context.Context, name string) error
	UpsertEndpoint(ctx context.Context, ep model.Endpoint) error
	DeleteEndpoint(ctx context.Context, mac string) error
	LookupAuthLog(ctx context.Context, f store.AuthLogFilter) ([]model.AuthEvent, error)

	LookupAdmin(ctx context.Context, username string) (AdminAccount, error)
	UpdateAdminPassword(ctx context.Context, username, hash string) error
	CreateSession(ctx context.Context, s Session) error
	LookupSession(ctx context.Context, tokenHash []byte) (Session, error)
	DeleteSession(ctx context.Context, tokenHash []byte) error

	LookupAcct(ctx context.Context, f store.AcctFilter) ([]model.AcctEvent, error)
	LookupAcctRadius(ctx context.Context, f store.AcctFilter) ([]model.RadiusAcctEvent, error)
	WriteAudit(ctx context.Context, e AuditEntry) error
}

// Storage record types live in the store package so both sides share them
// without an import cycle.
type (
	// AdminAccount is one management-plane login.
	AdminAccount = store.AdminAccount
	// Session is a bearer session; only TokenHash is persisted.
	Session = store.Session
	// AuditEntry records one management action.
	AuditEntry = store.AuditEntry
)

// Notifier broadcasts configuration changes to the authentication daemons
// (docs/design.md section 7.2); the Redis publish notifier is the fast
// path, the daemons' version poll is the fallback.
type Notifier interface {
	NotifyConfigChanged(ctx context.Context, version int64) error
}

// Server serves the management API.
type Server struct {
	guestSessions guestSessionCache
	backupDir     string // set at startup when scheduled exports are available
	cookieName    string
	LoginLimiter  ratelimit.Limiter
	loginSlots    chan struct{}
	mfaThrottle   *ratelimit.Memory
	mfaSlots      chan struct{}
	originWrites  sync.Mutex // serialize checks and writes across Portal, shared guest and SSO settings
	Store         AdminStore
	SessionTTL    time.Duration
	// Notifier, when set, is called after every successful configuration
	// write. Publish failures are logged, never fatal.
	Notifier Notifier
	// Sessions, when set, backs GET /v1/sessions.
	Sessions interface {
		List(ctx context.Context) ([]session.Entry, error)
	}
	// Limiter, when set, backs DELETE /v1/lockout/{username}.
	Limiter interface {
		Unlock(ctx context.Context, key string)
	}
	Log *slog.Logger
	// hub wakes node configuration long-polls (see handleNodeConfig).
	hub        configHub
	commandHub configHub
	// sysFwd mirrors audit entries to the configured syslog collectors;
	// refreshed from the store whenever configuration changes.
	sysFwd         *syslog.Forwarder
	NativeRelease  NativeRelease
	SoftwareDigest string
	ObservedName   string
	ObservedStore  AdminStore
	// CertOutDir, when set, lets certificate generation deploy PEM files
	// straight into the service configuration (FreeRADIUS EAP certs);
	// ReloadCmd runs afterwards (e.g. "docker kill --signal=HUP radius").
	CertOutDir      string
	InventoryCRLDir string
	ReloadCmd       string
	// PKIPassphrase encrypts stored CA private keys (AES-GCM/scrypt).
	// Empty stores them in the clear — development only.
	PKIPassphrase string
	// rotator does the compliance module's work over the keys of the
	// store's devices; nil when the store keeps none
	// (internal/compliance).
	rotator *compliance.Rotator
	oui     *ouiService
	// ManagementTest logs in to a device and looks: devmgmt.Test, or a
	// stand-in. It is told which of the device's servers are the
	// platform's, and says which it found.
	ManagementTest func(ctx context.Context, t devmgmt.Target, ours devmgmt.Ours) (devmgmt.Check, error)
	mux            *http.ServeMux
}

// NewServer wires the routes. ttl <= 0 means 8 hours.
func NewServer(store AdminStore, ttl time.Duration, log *slog.Logger) *Server {
	if ttl <= 0 {
		ttl = 8 * time.Hour
	}
	if log == nil {
		log = slog.Default()
	}
	s := &Server{loginSlots: make(chan struct{}, 8), LoginLimiter: ratelimit.NewMemory(ratelimit.Default), Store: store, SessionTTL: ttl, Log: log, ManagementTest: devmgmt.Test, mux: http.NewServeMux()}
	if ks, ok := store.(compliance.Store); ok {
		s.rotator = compliance.New(ks, log)
	}
	s.SetBrowserOrigin("")
	s.routes()
	return s
}

// Handler returns the root handler.
func (s *Server) Handler() http.Handler { return s.mux }

func (s *Server) routes() {
	s.registerSSO()
	s.registerMFA()
	m := s.mux
	m.HandleFunc("GET /v1/healthz", s.handleHealthz)
	m.HandleFunc("POST /v1/login", s.handleLogin)
	m.HandleFunc("GET /v1/setup/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"phase": "ready"})
	})
	m.HandleFunc("POST /v1/logout", s.auth(s.handleLogout))
	m.HandleFunc("GET /v1/me", s.auth(s.handleMe))
	if trial.Required {
		m.HandleFunc("GET /v1/trial", s.auth(s.trialLicense))
		m.HandleFunc("PUT /v1/trial", s.auth(s.trialLicense))
	}
	m.HandleFunc("GET /v1/access/sources", s.auth(s.accessSources))
	m.HandleFunc("GET /v1/access/{source}/{resource}", s.auth(s.accessView))
	m.HandleFunc("GET /v1/status", s.auth(s.handleStatus))
	m.HandleFunc("GET /v1/config", s.auth(s.handleConfig))
	m.HandleFunc("GET /v1/config/summary", s.auth(s.handleConfigSummary))
	m.HandleFunc("GET /v1/users", s.auth(s.handleUserList))
	m.HandleFunc("POST /v1/users", s.auth(s.handleUserCreate))
	m.HandleFunc("PUT /v1/users/{username}", s.auth(s.handleUserUpdate))
	m.HandleFunc("DELETE /v1/users/{username}", s.auth(s.handleUserDelete))
	m.HandleFunc("GET /v1/devices", s.auth(s.handleDeviceList))
	m.HandleFunc("POST /v1/devices", s.auth(s.handleDeviceCreate))
	m.HandleFunc("PUT /v1/devices/{name}", s.auth(s.handleDeviceUpdate))
	m.HandleFunc("DELETE /v1/devices/{name}", s.auth(s.handleDeviceDelete))
	m.HandleFunc("PUT /v1/policies", s.auth(s.handlePolicyOrder))
	m.HandleFunc("GET /v1/policies", s.auth(s.handlePolicyList))
	m.HandleFunc("POST /v1/policies", s.objectWrite(s.handlePolicyUpsert))
	m.HandleFunc("PUT /v1/policies/{name}", s.objectWrite(s.handlePolicyUpsert))
	m.HandleFunc("DELETE /v1/policies/{name}", s.auth(s.handlePolicyDelete))
	m.HandleFunc("GET /v1/acct", s.auth(s.handleAcct))
	m.HandleFunc("GET /v1/identity-sources", s.auth(s.handleSourceList))
	m.HandleFunc("POST /v1/identity-sources", s.objectWrite(s.handleSourceUpsert))
	m.HandleFunc("PUT /v1/identity-sources/{name}", s.objectWrite(s.handleSourceUpdate))
	m.HandleFunc("DELETE /v1/identity-sources/{name}", s.auth(s.handleSourceDelete))
	m.HandleFunc("GET /v1/sessions", s.auth(s.handleSessions))
	m.HandleFunc("GET /v1/command-sets", s.auth(s.handleCommandSets))
	m.HandleFunc("POST /v1/command-sets", s.objectWrite(s.handleCommandSetUpsert))
	m.HandleFunc("PUT /v1/command-sets/{name}", s.objectWrite(s.handleCommandSetUpsert))
	m.HandleFunc("DELETE /v1/command-sets/{name}", s.auth(s.handleCommandSetDelete))
	m.HandleFunc("GET /v1/tacacs-profiles", s.auth(s.handleTacacsProfiles))
	m.HandleFunc("POST /v1/tacacs-profiles", s.objectWrite(s.handleTacacsProfileUpsert))
	m.HandleFunc("PUT /v1/tacacs-profiles/{name}", s.objectWrite(s.handleTacacsProfileUpsert))
	m.HandleFunc("DELETE /v1/tacacs-profiles/{name}", s.auth(s.handleTacacsProfileDelete))
	m.HandleFunc("GET /v1/radius-profiles", s.auth(s.handleRadiusProfiles))
	m.HandleFunc("POST /v1/radius-profiles", s.objectWrite(s.handleRadiusProfileUpsert))
	m.HandleFunc("PUT /v1/radius-profiles/{name}", s.objectWrite(s.handleRadiusProfileUpsert))
	m.HandleFunc("DELETE /v1/radius-profiles/{name}", s.auth(s.handleRadiusProfileDelete))
	m.HandleFunc("GET /v1/time-ranges", s.auth(s.handleTimeRanges))
	m.HandleFunc("POST /v1/time-ranges", s.objectWrite(s.handleTimeRangeUpsert))
	m.HandleFunc("PUT /v1/time-ranges/{name}", s.objectWrite(s.handleTimeRangeUpsert))
	m.HandleFunc("DELETE /v1/time-ranges/{name}", s.auth(s.handleTimeRangeDelete))
	m.HandleFunc("GET /v1/endpoints", s.auth(s.handleEndpoints))
	m.HandleFunc("POST /v1/endpoints", s.objectWrite(s.handleEndpointUpsert))
	m.HandleFunc("PUT /v1/endpoints/{mac}", s.objectWrite(s.handleEndpointUpsert))
	m.HandleFunc("DELETE /v1/endpoints/{mac}", s.auth(s.handleEndpointDelete))
	m.HandleFunc("GET /v1/access-points", s.auth(s.accessPoints))
	m.HandleFunc("POST /v1/access-points", s.auth(s.accessPoints))
	m.HandleFunc("POST /v1/access-points/command-import", s.auth(s.importAPCommandOutput))
	m.HandleFunc("POST /v1/access-points/import", s.auth(s.accessPoints))
	m.HandleFunc("PUT /v1/access-points/{name}", s.auth(s.accessPoints))
	m.HandleFunc("DELETE /v1/access-points/{name}", s.auth(s.accessPoints))
	m.HandleFunc("GET /v1/authlog", s.auth(s.handleAuthLog))
	m.HandleFunc("POST /v1/policies/test", s.auth(s.handlePolicyTest))
	m.HandleFunc("POST /v1/password", s.auth(s.handlePasswordChange))
	m.HandleFunc("GET /v1/export", s.auth(s.handleExport))
	m.HandleFunc("GET /v1/backups", s.auth(s.backups))
	m.HandleFunc("POST /v1/backups", s.auth(s.backups))
	m.HandleFunc("GET /v1/backups/{id}/download", s.auth(s.backups))
	m.HandleFunc("POST /v1/import", s.auth(s.handleImport))
	m.HandleFunc("GET /v1/reports/evidence.csv", s.auth(s.exportReview))
	m.HandleFunc("GET /v1/reports/usage", s.auth(s.handleUsage))
	m.HandleFunc("GET /v1/reports/summary", s.auth(s.handleReport))
	m.HandleFunc("GET /v1/sessions/{id}/timeline", s.auth(s.handleSessionTimeline))
	m.HandleFunc("GET /v1/audit", s.auth(s.handleAudit))
	m.HandleFunc("GET /v1/stats", s.auth(s.handleStats))
	m.HandleFunc("DELETE /v1/lockout/{username}", s.auth(s.handleUnlock))
	s.registerOUI()
	s.registerPlatform()
	s.registerDist()
	s.registerKeys()
}

// configChanged runs the post-write hooks: publish the new version.
func (s *Server) configChanged(r *http.Request) {
	s.refreshSyslog(r.Context())
	s.notifyVersion(r.Context())
}
func (s *Server) notifyVersion(ctx context.Context) {
	version, err := s.Store.ConfigVersion(ctx)
	if err != nil {
		s.Log.Warn("config version read failed", "err", err)
		return
	}
	if s.Notifier != nil {
		if err := s.Notifier.NotifyConfigChanged(ctx, version); err != nil {
			s.Log.Warn("config change notification failed", "err", err, "version", version)
		}
	}
	s.hub.fire()
}

// --- plumbing ---

type ctxKey int

const userKey ctxKey = 1
const roleKey ctxKey = 2
const sessionExpiryKey ctxKey = 4 // 3 is nodeKey in dist.go.

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, browser := s.sessionToken(r)
		if browser && r.Method != http.MethodGet && r.Method != http.MethodHead && !browserWriteAllowed(r) {
			writeErr(w, http.StatusForbidden, "same-origin console request required")
			return
		}
		if token == "" {
			writeErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		sum := sha256.Sum256([]byte(token))
		sess, err := s.Store.LookupSession(r.Context(), sum[:])
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusUnauthorized, "invalid token")
			return
		case err != nil:
			writeErr(w, http.StatusInternalServerError, "session lookup failed")
			return
		case time.Now().After(sess.ExpiresAt):
			_ = s.Store.DeleteSession(r.Context(), sum[:])
			writeErr(w, http.StatusUnauthorized, "session expired")
			return
		}
		// RBAC: every request resolves the caller's role; writes must
		// fall inside the role's permission matrix.
		acc, err := s.Store.LookupAdmin(r.Context(), sess.Username)
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusUnauthorized, "account no longer available")
			return
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "account lookup failed")
			return
		}
		role := acc.Role
		ctx := context.WithValue(r.Context(), userKey, sess.Username)
		ctx = context.WithValue(ctx, roleKey, role)
		ctx = context.WithValue(ctx, sessionExpiryKey, sess.ExpiresAt)
		if roleAllowed(role, "read") {
			if r.Method != http.MethodGet && !roleAllowed(role, writePerm(r)) {
				writeErr(w, http.StatusForbidden, "role not permitted for this operation")
				return
			}
		} else {
			access, err := s.resolveCustomRole(ctx, sess.Username, role)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeErr(w, http.StatusForbidden, "role not permitted for this operation")
				} else {
					writeErr(w, http.StatusInternalServerError, "role lookup failed")
				}
				return
			}
			ctx = context.WithValue(ctx, scopedAccessKey{}, access)
			if !allowCustomRequest(r.WithContext(ctx)) {
				writeErr(w, http.StatusForbidden, "role not permitted for this operation")
				return
			}
		}
		s.serveScopedAdmin(w, r.WithContext(ctx), next)
	}
}

// Only handlers with transactional write-intent support register this wrapper.
func (s *Server) objectWrite(next http.HandlerFunc) http.HandlerFunc {
	return s.auth(func(w http.ResponseWriter, r *http.Request) {
		intent := r.URL.Query().Get("intent")
		if _, _, custom := customScope(r); custom {
			// Treat the HTTP method as authoritative: a create-only role
			// must not be able to replace an object by omitting the guard.
			expected := "create"
			if r.Method == http.MethodPut {
				expected = "update"
			}
			if intent != "" && intent != expected {
				writeErr(w, 400, "conflicting write intent")
				return
			}
			intent = expected
		}
		if intent == "" {
			next(w, r)
			return
		}
		if intent != "create" && intent != "update" {
			writeErr(w, 400, "write intent must be create or update")
			return
		}
		db, ok := s.Store.(interface {
			ObjectWriteContext(context.Context, bool) context.Context
		})
		if !ok {
			writeErr(w, 501, "conditional writes unavailable")
			return
		}
		next(w, r.WithContext(db.ObjectWriteContext(r.Context(), intent == "create")))
	})
}

func currentUser(r *http.Request) string {
	u, _ := r.Context().Value(userKey).(string)
	return u
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad json body: %w", err)
	}
	return nil
}

// refreshSyslog reloads collector targets from the current config.
func (s *Server) refreshSyslog(ctx context.Context) {
	cfg, _, err := s.Store.LoadConfig(ctx)
	if err != nil {
		return
	}
	if s.sysFwd == nil {
		s.sysFwd = &syslog.Forwarder{}
	}
	ts := make([]syslog.Target, 0, len(cfg.LogTargets))
	for _, lt := range cfg.LogTargets {
		ts = append(ts, syslog.Target{
			Name: lt.Name, Host: lt.Host, Port: lt.Port,
			Transport: lt.Transport, Severity: lt.Severity, Enabled: lt.Enabled,
		})
	}
	s.sysFwd.Update(ts)
}

func (s *Server) audit(r *http.Request, action string, detail map[string]any) {
	if s.sysFwd == nil {
		s.refreshSyslog(r.Context())
	}
	if s.sysFwd != nil {
		s.sysFwd.Forward("notice", "halocta-admin",
			fmt.Sprintf("audit user=%s action=%s", currentUser(r), action))
	}
	if err := s.Store.WriteAudit(r.Context(), AuditEntry{Username: currentUser(r), Action: action, Detail: detail}); err != nil {
		s.Log.Warn("audit write failed", "action", action, "err", err)
	}
}

func mapStoreErr(w http.ResponseWriter, err error, what string) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, store.ErrPortalEndpointGroupUsed), errors.Is(err, store.ErrPortalSponsorInUse), errors.Is(err, store.ErrPortalGateway), errors.Is(err, store.ErrRestoreWouldClear), errors.Is(err, store.ErrGroupChildren), errors.Is(err, store.ErrObjectExists), errors.Is(err, store.ErrObjectGone), errors.Is(err, store.ErrSourceOrderChanged), errors.Is(err, store.ErrActiveSequence), errors.Is(err, store.ErrSourceReferenced):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrEndpointPolicyReference):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrEndpointPolicyGroup), errors.Is(err, store.ErrGroupParent), errors.Is(err, store.ErrGroupCycle), errors.Is(err, store.ErrSourceOrderInput), errors.Is(err, store.ErrDefaultSequence):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, what+" not found")
	case errors.Is(err, store.ErrPortalMailbox), errors.Is(err, store.ErrPortalEndpointGroup), errors.Is(err, store.ErrPortalAppScope), errors.Is(err, store.ErrAPInput), errors.Is(err, store.ErrDHCPNode), errors.Is(err, store.ErrPortalSponsor), errors.Is(err, store.ErrPortalLoginGroup):
		writeErr(w, 400, err.Error())
	case errors.Is(err, store.ErrDHCPHandoff), errors.Is(err, store.ErrDHCPOptionsNode):
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
	case errors.Is(err, store.ErrDHCPRevision), errors.Is(err, store.ErrDHCPAssigned), errors.Is(err, store.ErrHostPlacement), errors.Is(err, store.ErrAPConflict), errors.Is(err, store.ErrSSOGlobalOnly), errors.Is(err, store.ErrGlobalSiteProtected), errors.Is(err, store.ErrSiteHasDevices):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrReadOnly):
		writeErr(w, http.StatusBadRequest, "built-in rows are read-only")
	default:
		writeErr(w, http.StatusInternalServerError, "store error")
	}
	return true
}

// --- handlers ---

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	browser := r.Header.Get(browserHeader) != ""
	if browser && !browserWriteAllowed(r) {
		writeErr(w, http.StatusForbidden, "same-origin console request required")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Username == "" || len(req.Username) > 256 || strings.ContainsAny(req.Username, "\r\n\x00") || req.Password == "" {
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	ctx := r.Context()
	key := fmt.Sprintf("management-login:%x", sha256.Sum256([]byte(strings.ToLower(req.Username))))
	if s.LoginLimiter.Locked(ctx, key) {
		writeErr(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		writeErr(w, http.StatusTooManyRequests, "login service busy")
		return
	}
	record := func(result string) {
		if err := s.Store.WriteAudit(ctx, AuditEntry{Username: req.Username, Action: "admin.login", Detail: map[string]any{"result": result}}); err != nil {
			s.Log.Warn("login audit failed")
		}
	}
	deny := func() {
		s.LoginLimiter.RecordFailure(ctx, key)
		record("denied")
		writeErr(w, http.StatusUnauthorized, "invalid credentials")
	}
	acct, err := s.Store.LookupAdmin(r.Context(), req.Username)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	role := ""
	if err == nil && acct.Source != "external" {
		// Local account: the break-in path. Its hash always decides,
		// even when the same name exists in a directory.
		if !identity.Verify(acct.Hash, req.Password) {
			deny()
			return
		}
		role = acct.Role
	} else {
		// Unknown locally or an external projection: authenticate via
		// the identity chain and map directory groups to admin roles.
		var denied error
		role, denied = s.externalAdminLogin(r, req.Username, req.Password)
		if denied != nil {
			deny()
			return
		}
	}

	var validUntil *time.Time
	if !roleAllowed(role, "read") {
		access, err := s.resolveCustomRole(ctx, req.Username, role)
		if err != nil {
			deny()
			return
		}
		validUntil = access.ValidUntil
	}
	token := make([]byte, 32)
	if _, err := rand.Read(token); err != nil {
		writeErr(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	b64 := base64.RawURLEncoding.EncodeToString(token)
	sum := sha256.Sum256([]byte(b64))
	expires := time.Now().Add(s.SessionTTL)
	if validUntil != nil && validUntil.Before(expires) {
		expires = *validUntil
	}
	sess := Session{TokenHash: sum[:], Username: req.Username, ExpiresAt: expires}
	if checked, ok := s.Store.(interface {
		CreateVerifiedSession(context.Context, Session, string) error
	}); ok && acct.Source != "external" && acct.Hash != "" {
		err = checked.CreateVerifiedSession(ctx, sess, acct.Hash)
	} else {
		err = s.Store.CreateSession(ctx, sess)
	}
	if errors.Is(err, store.ErrNotFound) {
		deny()
		return
	}
	if err != nil {
		s.Log.Error("session create", "username", req.Username, "err", err)
		writeErr(w, http.StatusInternalServerError, "session create failed")
		return
	}
	s.LoginLimiter.Unlock(ctx, key)
	record("success")
	w.Header().Set("Cache-Control", "no-store")
	if browser {
		s.setBrowserCookie(w, b64, expires)
		writeJSON(w, http.StatusOK, map[string]any{"username": req.Username, "expires_at": expires})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": b64, "expires_at": expires})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	token, browser := s.sessionToken(r)
	sum := sha256.Sum256([]byte(token))
	if err := s.Store.DeleteSession(r.Context(), sum[:]); err != nil {
		writeErr(w, http.StatusInternalServerError, "logout failed")
		return
	}
	if browser {
		s.setBrowserCookie(w, "", time.Unix(1, 0))
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	role, _ := r.Context().Value(roleKey).(string)
	expires, _ := r.Context().Value(sessionExpiryKey).(time.Time)
	result := map[string]any{
		"username": currentUser(r), "role": role,
		"expires_at": expires.UTC(), "server_time": time.Now().UTC(),
	}
	if access, ok := r.Context().Value(scopedAccessKey{}).(*scopedAccess); ok {
		result["permissions"] = access.Role.Permissions
		result["role_name"] = access.Role.Name
		result["role_revision"] = access.Role.Revision
		result["sites"] = access.Sites
		result["portals"] = access.Portals
		result["global_access"] = access.GlobalAccess
		result["builtin"] = false
		if access.ValidUntil != nil {
			result["valid_until"] = access.ValidUntil
		}
	} else {
		result["permissions"] = builtinPermissions(role)
		result["role_name"] = roleLabels[role]
		result["builtin"] = true
	}
	w.Header().Set("Cache-Control", "no-store")
	if trial.Required {
		result["trial"] = true
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	_, version, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"config_version": version})
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	cfg, version, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	devices := make([]deviceView, len(cfg.Devices))
	for i, device := range cfg.Devices {
		devices[i] = viewOf(device)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config_version": version,
		"users":          mfaUserViews(cfg),
		"devices":        devices,
		"policies":       cfg.Policies,
	})
}

// acctView is one accounting record as the UI lists it, both protocols
// in the same shape.
type acctView struct {
	Time     string `json:"time"`
	Protocol string `json:"protocol"`
	Event    string `json:"event"` // command | session-start | session-end
	Username string `json:"username"`
	Session  string `json:"session"`
	Device   string `json:"device,omitempty"` // the NAS address as the server saw it
	Source   string `json:"source,omitempty"` // where the administrator connected from
	Port     string `json:"port,omitempty"`
	Cmd      string `json:"cmd,omitempty"`
	Detail   string `json:"detail,omitempty"`
	PrivLvl  *int   `json:"priv_lvl,omitempty"`
	Elapsed  int64  `json:"elapsed,omitempty"` // session-end: seconds the session lasted
	Node     string `json:"node"`
	Site     string `json:"site,omitempty"` // the site the node belongs to
}

// handleAcct serves accounting records with server-side filters:
//
//	GET /v1/acct?protocol=&event=&username=&nas_ip=&site=&q=&from=&limit=
//
// protocol keeps one protocol (default both); event selects command,
// session-start or session-end; q is a substring on user, command and
// addresses.
func (s *Server) handleAcct(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 50
	if v := q.Get("limit"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &limit); err != nil || n != 1 || limit < 1 || limit > 500 {
			writeErr(w, http.StatusBadRequest, "limit must be 1..500")
			return
		}
	}
	f := store.AcctFilter{
		Username: q.Get("username"), NASIP: q.Get("nas_ip"), Event: q.Get("event"),
		Site: q.Get("site"), Q: strings.ToLower(q.Get("q")), Limit: limit,
	}
	switch f.Event {
	case "", "command", "config-change", "session-start", "session-end":
	default:
		writeErr(w, http.StatusBadRequest, "event must be command, config-change, session-start or session-end")
		return
	}
	if v := q.Get("from"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.From = t
		} else {
			writeErr(w, http.StatusBadRequest, "from must be RFC3339")
			return
		}
	}
	protocol := q.Get("protocol")

	var events []acctView
	if protocol != "radius" {
		tacacs, err := s.Store.LookupAcct(r.Context(), f)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "acct lookup failed")
			return
		}
		for _, e := range tacacs {
			v := acctView{
				Time: e.Time.UTC().Format(time.RFC3339), Protocol: e.Protocol, Event: e.Event(),
				Username: e.Username, Session: fmt.Sprintf("%d", e.Session),
				Device: e.NAS, Source: acctSource(e), Port: e.Port, Cmd: e.Cmd, Detail: e.Detail, Node: e.Node, Site: e.Site,
			}
			if n, err := strconv.Atoi(e.Arg("priv-lvl")); err == nil {
				v.PrivLvl = &n
			}
			v.Elapsed = sessionSeconds(e)
			events = append(events, v)
		}
	}
	if protocol != "tacacs" && f.Event != "config-change" {
		radius, err := s.Store.LookupAcctRadius(r.Context(), f)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "acct lookup failed")
			return
		}
		for _, e := range radius {
			event := "session-start"
			if e.Status == "stop" {
				event = "session-end"
			}
			events = append(events, acctView{
				Time: e.Time.UTC().Format(time.RFC3339), Protocol: "radius", Event: event,
				Username: e.Username, Session: e.SessionID,
				Device: e.NASIP, Source: e.FramedIP, Elapsed: e.SessionTime, Node: e.Node, Site: e.Site,
			})
		}
	}
	sort.Slice(events, func(i, j int) bool { return events[i].Time > events[j].Time })
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// FortiGate sometimes reports the administrator IP only in the login/logout
// description. Only trust a session event's explicit management endpoint.
var fortiSessionEndpoint = regexp.MustCompile(` (?:from|on) (?:https|ssh)\(([^()]+)\)$`)

func acctSource(e model.AcctEvent) string {
	if e.RemAddr != "" || !strings.HasPrefix(e.Detail, "Administrator ") ||
		(e.Event() != "session-start" && e.Event() != "session-end") {
		return e.RemAddr
	}
	if match := fortiSessionEndpoint.FindStringSubmatch(e.Detail); match != nil {
		if ip, err := netip.ParseAddr(match[1]); err == nil {
			return ip.String()
		}
	}
	return ""
}

// sessionSeconds is how long a session lasted, from the record that ended
// it. Cisco IOS reports elapsed_time; NX-OS reports start_time and
// stop_time as epoch seconds instead.
func sessionSeconds(e model.AcctEvent) int64 {
	if e.Event() != "session-end" {
		return 0
	}
	if n, err := strconv.ParseInt(e.Arg("elapsed_time"), 10, 64); err == nil && n >= 0 {
		return n
	}
	start, err1 := strconv.ParseInt(e.Arg("start_time"), 10, 64)
	stop, err2 := strconv.ParseInt(e.Arg("stop_time"), 10, 64)
	if err1 == nil && err2 == nil && stop >= start {
		return stop - start
	}
	return 0
}

// --- users ---

var ntHashRE = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

func validNTHash(s string) bool { return ntHashRE.MatchString(s) }

type userRequest struct {
	ExpiresAt json.RawMessage `json:"expires_at"`
	Email     *string         `json:"email"`
	Username  string          `json:"username"`
	FullName  string          `json:"full_name"`
	Groups    []string        `json:"groups"`
	Password  string          `json:"password"`
	Disabled  bool            `json:"disabled"`
	// NTHash is the optional MS-CHAPv2 credential mirror (hex MD4/UTF-16LE,
	// 32 hex chars); empty on update keeps the existing mirror.
	NTHash string `json:"nt_hash"`
	// MFASecret is the optional base32 TOTP secret; empty on update keeps
	// the existing one, "none" removes it.
	MFASecret string `json:"mfa_secret"`
	// TZ is the optional IANA time zone of the user (Asia/Shanghai); empty
	// inherits the zone of the first of the user's groups that sets one.
	TZ string `json:"tz,omitempty"`
}

type userView struct {
	Email     string     `json:"email,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Username  string     `json:"username"`
	FullName  string     `json:"full_name"`
	Groups    []string   `json:"groups"`
	Disabled  bool       `json:"disabled"`
	TZ        string     `json:"tz,omitempty"`
	// Capability flags, never the secrets themselves.
	MFAEnabled bool `json:"mfa_enabled"`
	NTHashSet  bool `json:"nt_hash_set"`
}

func userViewFrom(u model.User) userView {
	return userView{
		Email: u.Email, Username: u.Username, FullName: u.FullName, Groups: u.Groups, Disabled: u.Disabled, TZ: u.TZ, ExpiresAt: u.ExpiresAt,
		MFAEnabled: u.MFASecret != "", NTHashSet: u.NTHash != "",
	}
}

// cleanTimeZone validates an optional IANA zone name, trimmed; ok is false
// for a name the engine could not load (which would make the zone, or a
// time range naming it, silently unusable).
func cleanTimeZone(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", true
	}
	return name, snapshot.LoadZone(name) != nil
}

func (s *Server) handleUserList(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	users := mfaUserViews(cfg)
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	var req userRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !model.ValidLocalUsername(req.Username) {
		writeErr(w, http.StatusBadRequest, "invalid username")
		return
	}
	if len(req.Password) < 8 {
		writeErr(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	var expiresAt *time.Time
	if req.ExpiresAt != nil {
		if !certAdmin(r) {
			writeErr(w, http.StatusForbidden, "需要管理员权限设置有效期")
			return
		}
		if json.Unmarshal(req.ExpiresAt, &expiresAt) != nil || (expiresAt != nil && !expiresAt.After(time.Now())) {
			writeErr(w, http.StatusBadRequest, "到期时间必须晚于当前时间")
			return
		}
	}
	hash, err := identity.Hash(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash failed")
		return
	}
	if req.NTHash != "" && !validNTHash(req.NTHash) {
		writeErr(w, http.StatusBadRequest, "nt_hash must be 32 hex characters")
		return
	}
	if req.MFASecret == "none" {
		req.MFASecret = ""
	}
	tz, ok := cleanTimeZone(req.TZ)
	if !ok {
		writeErr(w, http.StatusBadRequest, "tz must be an IANA time zone name such as Asia/Shanghai")
		return
	}
	u := model.User{Username: req.Username, FullName: req.FullName, Groups: req.Groups, Hash: hash, NTHash: req.NTHash, MFASecret: req.MFASecret, Disabled: req.Disabled, TZ: tz, ExpiresAt: expiresAt}
	if req.Email != nil {
		u.Email = strings.TrimSpace(*req.Email)
		if u.Email != "" && !maildelivery.Address(u.Email) {
			writeErr(w, 400, "邮箱格式无效")
			return
		}
	}
	if err := s.Store.CreateUser(r.Context(), u); err != nil {
		if errors.Is(err, store.ErrUserExists) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeErr(w, http.StatusInternalServerError, "upsert failed")
		return
	}
	detail := map[string]any{"username": req.Username}
	if req.ExpiresAt != nil {
		detail["expires_at"] = u.ExpiresAt
	}
	s.audit(r, "user.create", detail)
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, userViewFrom(u))
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("username")
	var req userRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	var current *model.User
	for i := range cfg.Users {
		if cfg.Users[i].Username == name {
			current = &cfg.Users[i]
			break
		}
	}
	if current == nil {
		writeErr(w, http.StatusNotFound, "user not found")
		return
	}
	tz, ok := cleanTimeZone(req.TZ)
	if !ok {
		writeErr(w, http.StatusBadRequest, "tz must be an IANA time zone name such as Asia/Shanghai")
		return
	}
	if req.Email != nil {
		current.Email = strings.TrimSpace(*req.Email)
		if current.Email != "" && !maildelivery.Address(current.Email) {
			writeErr(w, 400, "邮箱格式无效")
			return
		}
	}
	current.FullName = req.FullName
	current.Groups = req.Groups
	current.Disabled = req.Disabled
	current.TZ = tz
	if req.NTHash != "" {
		if !validNTHash(req.NTHash) {
			writeErr(w, http.StatusBadRequest, "nt_hash must be 32 hex characters")
			return
		}
		current.NTHash = req.NTHash
	}
	if req.MFASecret != "" {
		if req.MFASecret == "none" {
			current.MFASecret = ""
		} else {
			current.MFASecret = req.MFASecret
		}
	}
	if req.Password != "" {
		if len(req.Password) < 8 {
			writeErr(w, http.StatusBadRequest, "password must be at least 8 characters")
			return
		}
		hash, err := identity.Hash(req.Password)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "hash failed")
			return
		}
		current.Hash = hash
	}
	if req.ExpiresAt != nil {
		if !certAdmin(r) {
			writeErr(w, 403, "需要管理员权限修改有效期")
			return
		}
		if json.Unmarshal(req.ExpiresAt, &current.ExpiresAt) != nil {
			writeErr(w, 400, "无效的到期时间")
			return
		}
	}
	if db, ok := s.Store.(interface {
		UpdateLocalProfile(context.Context, model.User, bool, bool, bool, bool) error
	}); ok {
		err = db.UpdateLocalProfile(r.Context(), *current, req.Password != "", req.NTHash != "", req.MFASecret != "", req.ExpiresAt != nil)
	} else if req.ExpiresAt != nil {
		writeErr(w, 503, "账户有效期不可用")
		return
	} else {
		err = s.Store.UpsertUser(r.Context(), *current)
	}
	if mapStoreErr(w, err, "user") {
		return
	}
	detail := map[string]any{"username": name, "password_changed": req.Password != ""}
	if req.ExpiresAt != nil {
		detail["expires_at"] = current.ExpiresAt
	}
	s.audit(r, "user.update", detail)
	s.configChanged(r)
	writeJSON(w, http.StatusOK, userViewFrom(*current))
}

func (s *Server) handleUserDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("username")
	if err := s.Store.DeleteUser(r.Context(), name); mapStoreErr(w, err, "user") {
		return
	}
	s.audit(r, "user.delete", map[string]any{"username": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

// --- policies ---

// policyRefs indexes the reusable entities policies may reference, for
// compile-time validation and the tester engine.
func policyRefs(cfg model.Config) policy.Refs {
	refs := policy.Refs{Devices: cfg.Devices, TacacsProfiles: map[string]model.TacacsProfile{}, RadiusProfiles: map[string]model.RadiusProfile{}, CommandSets: map[string]model.CommandSet{}, TimeRanges: map[string]model.TimeRange{}}
	for _, cs := range cfg.CommandSets {
		refs.CommandSets[cs.Name] = cs
	}
	for _, pr := range cfg.TacacsProfiles {
		refs.TacacsProfiles[pr.Name] = pr
	}
	for _, pr := range cfg.RadiusProfiles {
		refs.RadiusProfiles[pr.Name] = pr
	}
	for _, tr := range cfg.TimeRanges {
		refs.TimeRanges[tr.Name] = tr
	}
	return refs
}

func (s *Server) handlePolicyList(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	// Compile like the runtime does so the UI can show rules that are
	// stored but skipped (dangling references, bad regexes) as what they
	// are instead of a healthy-looking "enabled".
	skipped := policy.New(cfg.Policies, policyRefs(cfg)).Skipped
	if skipped == nil {
		skipped = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"policies": cfg.Policies, "skipped": skipped})
}

// referrers lists the policies that apply the named object, directly or
// (for a command set) through the shell profile they apply. Deleting an
// object on this list would leave those policies referencing something
// that no longer exists — the engine then skips them, so a policy that
// shows as enabled silently stops matching.
func referrers(cfg model.Config, kind, name string) []string {
	var out []string
	for _, p := range cfg.Policies {
		hits := false
		switch kind {
		case "tacacs_profile":
			hits = p.Outputs.TacacsProfileRef == name
		case "command_set":
			hits = p.Outputs.CommandSet == name
			if !hits {
				for _, pr := range cfg.TacacsProfiles {
					if pr.Name == p.Outputs.TacacsProfileRef && pr.CommandSet == name {
						hits = true
					}
				}
			}
		case "radius_profile":
			hits = p.Outputs.RadiusProfileRef == name
		case "endpoint_group":
			for _, r := range policy.Conditions(p.Match) {
				hits = hits || (r.Field == "endpoint_groups" && slices.Contains(r.Values, name))
			}
		case "time_range":
			// Any rule may name the range.
			for _, r := range policy.Conditions(p.Match) {
				hits = hits || (r.Field == "time_range" && len(r.Values) > 0 && r.Values[0] == name)
			}
		}
		if hits {
			out = append(out, p.Name)
		}
	}
	return out
}

// refuseIfReferenced loads the configuration and answers 400 when a policy
// still applies the object. It reports whether the request was answered.
func (s *Server) refuseIfReferenced(w http.ResponseWriter, r *http.Request, kind, name string) bool {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return true
	}
	return writeReferenced(w, referrers(cfg, kind, name))
}

// writeReferenced answers 400 naming the policies that keep an object in
// use; it reports whether it answered.
func writeReferenced(w http.ResponseWriter, refs []string) bool {
	if len(refs) == 0 {
		return false
	}
	quoted := make([]string, len(refs))
	for i, r := range refs {
		quoted[i] = strconv.Quote(r)
	}
	writeErr(w, http.StatusBadRequest, "still applied by policy "+strings.Join(quoted, ", ")+": remove it there first")
	return true
}

// handleConfigSummary reports what the policy pages' header shows: the
// latest configuration change (every save is applied as it is written —
// there is no separate deploy step) and the rules the engine is skipping,
// each with the reason. An empty issues list means every policy is in
// effect as saved.
func (s *Server) handleConfigSummary(w http.ResponseWriter, r *http.Request) {
	cfg, version, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	issues := policy.New(cfg.Policies, policyRefs(cfg)).Skipped
	if issues == nil {
		issues = []string{}
	}
	out := map[string]any{
		"version": version,
		"issues":  issues,
	}
	if last, ok := s.Store.(interface {
		LastConfigChange(context.Context) (store.ConfigChange, error)
	}); ok {
		change, err := last.LastConfigChange(r.Context())
		switch {
		case err == nil:
			out["changed_at"] = change.At.UTC().Format(time.RFC3339)
			out["changelog"] = change.Changelog
		case errors.Is(err, store.ErrNotFound):
			out["changed_at"] = nil
		default:
			writeErr(w, http.StatusInternalServerError, "config change read failed")
			return
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePolicyUpsert(w http.ResponseWriter, r *http.Request) {
	var p model.Policy
	if err := decode(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if name := r.PathValue("name"); name != "" && name != p.Name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if p.Name == "" {
		writeErr(w, http.StatusBadRequest, "policy name required")
		return
	}
	if level := p.Outputs.PrivLvl; level != nil && (*level < 0 || *level > 15) {
		writeErr(w, http.StatusBadRequest, "priv_lvl must be between 0 and 15")
		return
	}
	// Reject broken rules at write time: compile exactly this policy
	// against the current entity references so typos fail at save.
	cfgNow, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	if err := p.ValidateAccessType(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if n := p.Outputs.MaxWirelessDevices; n < 0 || n > 1024 || n > 0 && (!p.Allow || p.Match.Protocol == "tacacs") {
		writeErr(w, 400, "wireless device limit requires a RADIUS permit policy and a value from 0 to 1024")
		return
	}
	if !p.Outputs.MFA.Valid() {
		writeErr(w, 400, "invalid MFA mode")
		return
	}
	refs := policyRefs(cfgNow)
	if _, found := refs.RadiusProfiles[p.Outputs.RadiusProfileRef]; p.Outputs.RadiusProfileRef != "" && !found {
		// The runtime compiler skips disabled rules entirely.
		writeErr(w, http.StatusBadRequest, "The selected RADIUS profile does not exist.")
		return
	}
	if !preservesRuleTimeout(p, cfgNow.Policies) {
		writeErr(w, http.StatusBadRequest, "Set Session-Timeout in a RADIUS profile and select that profile in the access rule.")
		return
	}
	if len(p.Match.TacacsDevices) > 0 {
		if p.Match.Protocol != "tacacs" {
			writeErr(w, 400, "device authorization requires TACACS+")
			return
		}
		for _, name := range p.Match.TacacsDevices {
			if !slices.ContainsFunc(cfgNow.Devices, func(d model.Device) bool {
				return d.Name == name && policy.MatchesPlatform(p.Match.TacacsPlatform, d.Vendor)
			}) {
				writeErr(w, 400, "device outside selected platform: "+name)
				return
			}
		}
	}
	if platform := p.Match.TacacsPlatform; platform != "" {
		if p.Match.Protocol != "tacacs" || platform != policy.Platform(platform) || !serverNameRE.MatchString(platform) {
			writeErr(w, 400, "invalid TACACS+ device platform")
			return
		}
		profile, named := refs.TacacsProfiles[p.Outputs.TacacsProfileRef]
		if !named {
			profile.Args = p.Outputs.Args
		}
		bound := policy.ProfilePlatform(profile, refs.CommandSets)
		if p.Allow && bound != "" && bound != platform {
			writeErr(w, 400, "authorization profile belongs to another platform")
			return
		}
		cmd := refs.CommandSets[p.Outputs.CommandSet]
		if p.Allow && cmd.Platform != "" && policy.Platform(cmd.Platform) != platform {
			writeErr(w, 400, "command set belongs to another platform")
			return
		}
		if platform == "fortinet" && p.Allow && bound != "fortinet" {
			writeErr(w, 400, "select a FortiGate administrator profile")
			return
		}
	}
	check := p
	if p.Match.UsesEndpointGroups() {
		check.Enabled = true
		if err := p.Match.ValidateEndpointGroups(func(name string) bool {
			return slices.ContainsFunc(cfgNow.EndpointGroups, func(g model.EndpointGroup) bool { return g.Name == name })
		}); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if p.Match.TacacsPlatform != "" || len(p.Match.TacacsDevices) != 0 {
		check.Enabled = true
	}
	args := p.Outputs.Args
	if pr, ok := refs.TacacsProfiles[p.Outputs.TacacsProfileRef]; ok {
		args = pr.Args
	}
	if p.Allow {
		hasCommandOrLevel := p.Outputs.CommandSet != "" || len(p.Outputs.CmdDeny)+len(p.Outputs.CmdAllow) > 0 || p.Outputs.PrivLvl != nil
		if err := validateFortiAuthorization(args, hasCommandOrLevel); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	for _, rule := range p.Match.Rules {
		if rule.Field == "ad_groups" {
			check.Enabled = true
			for _, ref := range rule.ADGroups {
				if !slices.ContainsFunc(cfgNow.IdentitySources, func(src model.IdentitySource) bool { return src.Type == "ad" && src.Name == ref.Source }) {
					writeErr(w, 400, "unknown AD source: "+ref.Source)
					return
				}
			}
		}
		if rule.Field == "ssid" || rule.Field == "access_point" || rule.Field == "access_site" || rule.Field == "access_type" {
			if strings.EqualFold(p.Match.Protocol, "tacacs") {
				writeErr(w, http.StatusBadRequest, rule.Field+" requires RADIUS")
				return
			}
			check.Enabled = true
		}
	}
	if skipped := policy.New([]model.Policy{check}, refs).Skipped; len(skipped) > 0 {
		writeErr(w, http.StatusBadRequest, strings.Join(skipped, "; "))
		return
	}
	if err := s.Store.UpsertPolicy(r.Context(), p); err != nil {
		mapStoreErr(w, err, "policy")
		return
	}
	s.audit(r, "policy.upsert", map[string]any{"name": p.Name})
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handlePolicyOrder(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Order []store.OrderedPolicy `json:"order"`
	}
	if err := decode(r, &body); err != nil || len(body.Order) == 0 {
		writeErr(w, 400, "expected a non-empty policy order")
		return
	}
	writer, ok := s.Store.(interface {
		ReorderPolicies(context.Context, []store.OrderedPolicy) error
	})
	if !ok {
		writeErr(w, 501, "order update unavailable")
		return
	}
	err := writer.ReorderPolicies(r.Context(), body.Order)
	if errors.Is(err, store.ErrPolicyOrderChanged) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, "order update failed")
		return
	}
	s.audit(r, "policy.reorder", map[string]any{"order": body.Order})
	s.configChanged(r)
	writeJSON(w, 200, map[string]bool{"saved": true})
}

func (s *Server) handlePolicyDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if err := s.Store.DeletePolicy(r.Context(), name); mapStoreErr(w, err, "policy") {
		return
	}
	s.audit(r, "policy.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	distributed, hasSites := s.Store.(interface {
		RadiusSiteSessions(context.Context) ([]session.Entry, error)
	})
	if s.Sessions == nil && !hasSites {
		writeErr(w, http.StatusNotImplemented, "session registry not configured")
		return
	}
	entries := []session.Entry{}
	if hasSites {
		siteEntries, err := distributed.RadiusSiteSessions(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "site session list failed")
			return
		}
		entries = append(entries, siteEntries...)
	}
	if _, _, custom := customScope(r); !custom && s.Sessions != nil {
		local, err := s.Sessions.List(r.Context())
		if err != nil {
			if !hasSites {
				writeErr(w, http.StatusInternalServerError, "session list failed")
				return
			}
			s.Log.Warn("local session list failed", "err", err)
		} else {
			if reader, ok := s.Store.(interface {
				FillLocalRadiusClientIPs(context.Context, []session.Entry) error
			}); ok {
				if err := reader.FillLocalRadiusClientIPs(r.Context(), local); err != nil {
					s.Log.Warn("could not read local RADIUS accounting addresses", "err", err)
				}
			}
			entries = append(entries, local...)
		}
	}
	var endpoints []*model.RadiusEndpointInfo
	for _, e := range entries {
		if e.Endpoint != nil {
			endpoints = append(endpoints, e.Endpoint)
		}
	}
	s.enrichRadiusEndpoints(r.Context(), endpoints)
	writeJSON(w, http.StatusOK, map[string]any{"sessions": entries})
}

func (s *Server) handleCommandSets(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"command_sets": cfg.CommandSets})
}

func (s *Server) handleCommandSetUpsert(w http.ResponseWriter, r *http.Request) {
	var cs model.CommandSet
	if err := decode(r, &cs); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("name"); id != "" && id != cs.Name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if cs.Name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	if cs.DefaultAction == "" {
		cs.DefaultAction = "deny"
	}
	if cs.DefaultAction != "permit" && cs.DefaultAction != "deny" {
		writeErr(w, http.StatusBadRequest, "default_action must be permit or deny")
		return
	}
	for i, e := range cs.Entries {
		if strings.TrimSpace(e.Pattern) == "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("entry %d: pattern required", i+1))
			return
		}
		if _, err := regexp.Compile("^(?:" + e.Pattern + ")$"); err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("entry %q: %v", e.Pattern, err))
			return
		}
		if e.Action != "permit" && e.Action != "deny" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("entry %q: action must be permit or deny", e.Pattern))
			return
		}
	}
	// Built-in sets ship with the binary and are read-only reference
	// templates; the pre-check gives a clear 400 (the store guards too).
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	for _, existing := range cfg.CommandSets {
		if existing.Name == cs.Name && existing.Builtin {
			writeErr(w, http.StatusBadRequest, "built-in command set is read-only")
			return
		}
	}
	if err := s.Store.UpsertCommandSet(r.Context(), cs); err != nil {
		mapStoreErr(w, err, "command set")
		return
	}
	s.audit(r, "command_set.upsert", map[string]any{"name": cs.Name})
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, cs)
}

func (s *Server) handleCommandSetDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	// Built-in sets are read-only reference templates: they can neither be
	// edited nor removed.
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	for _, cs := range cfg.CommandSets {
		if cs.Name == name && cs.Builtin {
			writeErr(w, http.StatusBadRequest, "built-in command set is read-only")
			return
		}
	}
	if writeReferenced(w, referrers(cfg, "command_set", name)) {
		return
	}
	if err := s.Store.DeleteCommandSet(r.Context(), name); mapStoreErr(w, err, "command set") {
		return
	}
	s.audit(r, "command_set.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

// Never return a saved enable password, including in the legacy profile
// representation used by the editor. Empty PUTs preserve the stored value.
func publicTacacsProfiles(src []model.TacacsProfile) []model.TacacsProfile {
	out := slices.Clone(src)
	for i := range out {
		out[i].EnablePassword = ""
	}
	return out
}

func (s *Server) handleTacacsProfiles(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	if r.URL.Query().Get("authorization") != "1" {
		writeJSON(w, http.StatusOK, map[string]any{"tacacs_profiles": publicTacacsProfiles(cfg.TacacsProfiles)})
		return
	}
	type profileView struct {
		Builtin     bool                `json:"builtin"`
		Name        string              `json:"name"`
		Description string              `json:"description"`
		CommandSet  string              `json:"command_set,omitempty"`
		Platform    string              `json:"platform,omitempty"`
		Args        []string            `json:"args,omitempty"`
		Replies     map[string][]string `json:"replies"`
	}
	platforms := map[string]int{"fortinet": 0, "cisco": 0, "cisco-nxos": 0, "cisco-asa": 0, "huawei": 0, "h3c": 0, "juniper": 0, "f5": 0}
	for _, d := range cfg.Devices {
		if v := policy.Platform(d.Vendor); v != "" {
			platforms[v]++
		}
	}
	sets := policyRefs(cfg).CommandSets
	out := make([]profileView, 0, len(cfg.TacacsProfiles))
	for _, profile := range cfg.TacacsProfiles {
		bound := policy.ProfilePlatform(profile, sets)
		view := profileView{Builtin: profile.Builtin, Name: profile.Name, Description: profile.Description, Platform: bound, CommandSet: profile.CommandSet, Args: profile.Args, Replies: map[string][]string{}}
		level := 1
		if profile.PrivLvl != nil {
			level = *profile.PrivLvl
		}
		for platform := range platforms {
			if bound != "" && platform != bound {
				continue
			}
			if platform == "fortinet" {
				if bound == "fortinet" {
					view.Replies[platform] = []string{"service=fortigate"}
					for _, a := range profile.Args {
						if strings.HasPrefix(a, "admin_prof=") || strings.HasPrefix(a, "memberof=") || strings.HasPrefix(a, "vdom=") {
							view.Replies[platform] = append(view.Replies[platform], a)
						}
					}
				}
			} else {
				view.Replies[platform] = tacacs.ShellArgs(platform, level, profile.Args)
			}
		}
		out = append(out, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tacacs_profiles": out, "device_platforms": platforms})
}

func validateFortiAuthorization(args []string, hasCommandOrLevel bool) error {
	fortiProfiles := 0
	for _, a := range args {
		key, value, _ := strings.Cut(a, "=")
		if key != "admin_prof" && key != "memberof" && key != "vdom" {
			continue
		}
		if strings.TrimSpace(value) == "" || len(a) > 255 || strings.ContainsAny(value, "\r\n\x00") {
			return errors.New("invalid FortiGate authorization attribute")
		}
		if key == "admin_prof" {
			fortiProfiles++
		}
	}
	if fortiProfiles > 1 || fortiProfiles == 1 && (hasCommandOrLevel) {
		return errors.New("select one FortiGate admin_prof and leave command set and privilege level empty")
	}
	return nil
}

func (s *Server) handleTacacsProfileUpsert(w http.ResponseWriter, r *http.Request) {
	var pr model.TacacsProfile
	if err := decode(r, &pr); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if pr.Name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	if name := r.PathValue("name"); name != "" && name != pr.Name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if level := pr.PrivLvl; level != nil && (*level < 0 || *level > 15) {
		writeErr(w, http.StatusBadRequest, "priv_lvl must be between 0 and 15")
		return
	}
	if err := validateFortiAuthorization(pr.Args, pr.CommandSet != "" || pr.PrivLvl != nil); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	// Built-in profiles are read-only reference templates (the store
	// guards too).
	exists := false
	for _, existing := range cfg.TacacsProfiles {
		if existing.Name == pr.Name {
			exists = true
			if existing.Builtin {
				writeErr(w, http.StatusBadRequest, "built-in shell profile is read-only")
				return
			}
			if r.Method == http.MethodPut && pr.EnablePassword == "" {
				pr.EnablePassword = existing.EnablePassword
			}
			break
		}
	}
	if r.Method == http.MethodPut && !exists {
		writeErr(w, http.StatusNotFound, "shell profile not found")
		return
	}
	if pr.CommandSet != "" {
		found := false
		for _, cs := range cfg.CommandSets {
			if cs.Name == pr.CommandSet {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, http.StatusBadRequest, "unknown command_set "+pr.CommandSet)
			return
		}
	}
	if err := s.Store.UpsertTacacsProfile(r.Context(), pr); err != nil {
		mapStoreErr(w, err, "shell profile")
		return
	}
	s.audit(r, "tacacs_profile.upsert", map[string]any{"name": pr.Name})
	s.configChanged(r)
	pr.EnablePassword = ""
	writeJSON(w, http.StatusCreated, pr)
}

func (s *Server) handleTacacsProfileDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	// Built-in profiles are read-only reference templates: they can
	// neither be edited nor removed.
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	for _, pr := range cfg.TacacsProfiles {
		if pr.Name == name && pr.Builtin {
			writeErr(w, http.StatusBadRequest, "built-in shell profile is read-only")
			return
		}
	}
	if writeReferenced(w, referrers(cfg, "tacacs_profile", name)) {
		return
	}
	if err := s.Store.DeleteTacacsProfile(r.Context(), name); mapStoreErr(w, err, "tacacs profile") {
		return
	}
	s.audit(r, "tacacs_profile.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRadiusProfiles(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"radius_profiles": cfg.RadiusProfiles})
}

func (s *Server) handleRadiusProfileUpsert(w http.ResponseWriter, r *http.Request) {
	var pr model.RadiusProfile
	if err := decode(r, &pr); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if pr.Name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	if name := r.PathValue("name"); name != "" && name != pr.Name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	attrs := pr.Attrs()
	if !validProfileTimeouts(attrs) {
		writeErr(w, http.StatusBadRequest, "Session-Timeout must be a whole number of seconds from 0 to 4294967295")
		return
	}
	if err := attrs.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.UpsertRadiusProfile(r.Context(), pr); err != nil {
		mapStoreErr(w, err, "RADIUS profile")
		return
	}
	s.audit(r, "radius_profile.upsert", map[string]any{"name": pr.Name})
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, pr)
}

func (s *Server) handleRadiusProfileDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.refuseIfReferenced(w, r, "radius_profile", name) {
		return
	}
	if err := s.Store.DeleteRadiusProfile(r.Context(), name); mapStoreErr(w, err, "radius profile") {
		return
	}
	s.audit(r, "radius_profile.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTimeRanges(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"time_ranges": cfg.TimeRanges})
}

func (s *Server) handleTimeRangeUpsert(w http.ResponseWriter, r *http.Request) {
	var tr model.TimeRange
	if err := decode(r, &tr); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if id := r.PathValue("name"); id != "" && id != tr.Name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if tr.Name == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	tw := model.TimeWindow{Weekdays: tr.Weekdays, Start: tr.Start, End: tr.End, TZ: tr.TZ}
	// Reuse the engine's window parser for validation.
	if skipped := policy.New([]model.Policy{{Name: "probe", Priority: 1, Enabled: true, Allow: true, Match: model.Match{Time: &tw}}}, policy.Refs{}).Skipped; len(skipped) > 0 {
		writeErr(w, http.StatusBadRequest, strings.Join(skipped, "; "))
		return
	}
	if err := s.Store.UpsertTimeRange(r.Context(), tr); err != nil {
		mapStoreErr(w, err, "time range")
		return
	}
	s.audit(r, "time_range.upsert", map[string]any{"name": tr.Name})
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, tr)
}

func (s *Server) handleTimeRangeDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.refuseIfReferenced(w, r, "time_range", name) {
		return
	}
	if err := s.Store.DeleteTimeRange(r.Context(), name); mapStoreErr(w, err, "time range") {
		return
	}
	s.audit(r, "time_range.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleEndpoints(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	if s.oui == nil {
		writeJSON(w, http.StatusOK, map[string]any{"endpoints": cfg.Endpoints})
		return
	}
	macs := make([]string, 0, len(cfg.Endpoints))
	for _, ep := range cfg.Endpoints {
		macs = append(macs, ep.MAC)
	}
	vendors, err := s.oui.store.OUIMatches(r.Context(), macs)
	if err != nil {
		writeErr(w, 500, "cannot read MAC vendors")
		return
	}
	endpoints := make([]endpointView, 0, len(cfg.Endpoints))
	for _, ep := range cfg.Endpoints {
		endpoints = append(endpoints, endpointView{ep, vendors[ep.MAC]})
	}
	writeJSON(w, 200, map[string]any{"endpoints": endpoints})
}

func (s *Server) handleEndpointUpsert(w http.ResponseWriter, r *http.Request) {
	var ep model.Endpoint
	if err := decode(r, &ep); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ep.MAC = strings.ToLower(strings.TrimSpace(ep.MAC))
	if id := r.PathValue("mac"); id != "" && strings.ToLower(id) != ep.MAC {
		writeErr(w, http.StatusBadRequest, "mac in body and path differ")
		return
	}
	if !isNormalizedMAC(ep.MAC) {
		writeErr(w, http.StatusBadRequest, "mac must be aa:bb:cc:dd:ee:ff")
		return
	}
	if err := s.Store.UpsertEndpoint(r.Context(), ep); err != nil {
		mapStoreErr(w, err, "endpoint")
		return
	}
	s.audit(r, "endpoint.upsert", map[string]any{"mac": ep.MAC})
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, ep)
}

func (s *Server) handleEndpointDelete(w http.ResponseWriter, r *http.Request) {
	mac := strings.ToLower(r.PathValue("mac"))
	if err := s.Store.DeleteEndpoint(r.Context(), mac); mapStoreErr(w, err, "endpoint") {
		return
	}
	s.audit(r, "endpoint.delete", map[string]any{"mac": mac})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

func isNormalizedMAC(s string) bool {
	if len(s) != 17 {
		return false
	}
	for i, c := range s {
		if i%3 == 2 {
			if c != ':' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// handleAuthLog serves authentication outcomes with server-side filters:
//
//	GET /v1/authlog?username=&result=&protocol=&node=&nas_ip=&site=&endpoint_mac=&q=&from=&to=&limit=
//
// result is one outcome or "failure" for every non-success outcome; q is a
// substring on user and addresses.
func (s *Server) handleAuthLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &limit); err != nil || n != 1 || limit < 1 || limit > 500 {
			writeErr(w, http.StatusBadRequest, "limit must be 1..500")
			return
		}
	}
	var f store.AuthLogFilter
	if raw := q.Get("endpoint_mac"); raw != "" {
		if !snapshot.IsMAC(raw) {
			writeErr(w, http.StatusBadRequest, "请输入完整的 48 位 MAC 地址")
			return
		}
		f.EndpointMAC = snapshot.NormalizeMAC(raw)
	}
	f.AccessType = q.Get("access_type")
	if f.AccessType != "" && (!model.ValidAccessFilter(f.AccessType) || q.Get("protocol") == "sso") {
		writeErr(w, http.StatusBadRequest, "invalid access type")
		return
	}
	f.Method = q.Get("method")
	f.Username = q.Get("username")
	f.Result = q.Get("result")
	f.Protocol = q.Get("protocol")
	f.Node = q.Get("node")
	f.NASIP = q.Get("nas_ip")
	f.Site = q.Get("site")
	f.Q = strings.ToLower(q.Get("q"))
	// The dashboard asks for failures; the platform's own test logins,
	// which are bound to be refused, are not any of them.
	if q.Get("exclude_probes") == "1" {
		f.NotUser = model.ProbeUser
	}
	if v := q.Get("from"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.From = t
		} else {
			writeErr(w, http.StatusBadRequest, "from must be RFC3339")
			return
		}
	}
	if v := q.Get("to"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			f.To = t
		} else {
			writeErr(w, http.StatusBadRequest, "to must be RFC3339")
			return
		}
	}
	f.Limit = limit
	events, err := s.Store.LookupAuthLog(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "auth log lookup failed")
		return
	}
	var endpoints []*model.RadiusEndpointInfo
	for _, e := range events {
		if e.Endpoint != nil {
			endpoints = append(endpoints, e.Endpoint)
		}
	}
	s.enrichRadiusEndpoints(r.Context(), endpoints)
	if events == nil {
		events = []model.AuthEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// handlePolicyTest simulates a request against the current rules and
// returns the full evaluation chain (the policy tester UI).
func (s *Server) handlePolicyTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username       string             `json:"username"`
		UserGroups     []string           `json:"user_groups,omitempty"`
		EndpointGroups []string           `json:"endpoint_groups,omitempty"`
		ADGroups       []model.ADGroupRef `json:"ad_groups,omitempty"`
		Device         string             `json:"device,omitempty"`
		DeviceIP       string             `json:"device_ip,omitempty"`
		DeviceGroups   []string           `json:"device_groups,omitempty"`
		Protocol       string             `json:"protocol"`
		SSID           string             `json:"ssid"`
		APName         string             `json:"ap_name"`
		BSSID          string             `json:"bssid"`
		RadiusSource   string             `json:"radius_source"`
		AccessType     string             `json:"access_type"`
		NASPortType    string             `json:"nas_port_type"`
		RadiusMethod   string             `json:"radius_method"`
		Time           string             `json:"time,omitempty"` // RFC3339, empty = now
		Cmd            string             `json:"cmd,omitempty"`
		// UserTZ overrides the zone resolved from the user's record (their
		// own, else their first group's): a zone name, or "" to simulate
		// a user without one. Absent = resolve.
		UserTZ *string `json:"user_tz,omitempty"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.AccessType != "" && (req.Protocol != "radius" || !model.ValidAccessFilter(req.AccessType)) {
		writeErr(w, http.StatusBadRequest, "invalid simulated access type")
		return
	}
	mab := req.Protocol == "radius" && strings.EqualFold(strings.TrimSpace(req.RadiusMethod), "mab")
	if mab && req.RadiusSource != "" {
		writeErr(w, http.StatusBadRequest, "MAC 认证（MAB）不使用账号身份源，请清空身份源后重试。")
		return
	}
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	if len(req.EndpointGroups) != 0 {
		if req.Protocol != "radius" {
			writeErr(w, http.StatusBadRequest, "终端组条件仅适用于 RADIUS")
			return
		}
		for _, name := range req.EndpointGroups {
			if !slices.ContainsFunc(cfg.EndpointGroups, func(g model.EndpointGroup) bool { return g.Name == name }) {
				writeErr(w, http.StatusBadRequest, "未知终端组 "+name)
				return
			}
		}
	}
	// Mirror the RADIUS node's MAB identity. Explicit endpoint groups are
	// hypothetical. Otherwise even a catch-all rule needs an enabled MAC.
	directory := snapshot.NewDirectory(cfg)
	var endpointStatus, userTZ string
	groups := req.UserGroups
	if mab {
		req.RadiusMethod = "mab"
		// The node classifies MAB when there is no stronger NAS evidence.
		if req.AccessType == "" {
			req.AccessType = "mab"
		}
		req.ADGroups = nil
		if len(req.EndpointGroups) > 0 {
			endpointStatus = "simulated"
		} else if ep, ok := directory.LookupEndpoint(req.Username); ok && ep.Enabled && snapshot.IsMAC(req.Username) {
			endpointStatus = "registered"
			req.EndpointGroups = ep.Groups
		} else {
			endpointStatus = "unavailable"
		}
		// Older MAB rules check user_groups. Never infer account groups or
		// an account time zone from a local user named after this MAC.
		groups = req.EndpointGroups
	} else {
		for _, u := range cfg.Users {
			if u.Username == req.Username {
				if groups == nil {
					groups = u.Groups
				}
				userTZ = u.TZ
				break
			}
		}
	}
	// A request is the device's whichever of its addresses it comes to, or
	// is named by: entry is that address's own entry.
	device, entry, deviceGroups := req.Device, "", req.DeviceGroups
	if device != "" || req.DeviceIP != "" {
		inventory, err := snapshot.Build(0, model.Config{Devices: cfg.Devices})
		if err != nil {
			writeErr(w, 500, "invalid device inventory")
			return
		}
		if device == "" {
			if d, e, ok := inventory.DeviceByIP(req.DeviceIP); ok {
				device, entry = d.Name, e.Name
			}
		} else if d, e, ok := inventory.DeviceNamed(device); ok {
			device, entry = d.Name, e.Name
		}
	}
	if device != "" && deviceGroups == nil {
		for _, d := range cfg.Devices {
			if d.Name == device {
				deviceGroups = d.Groups
				break
			}
		}
	}
	if deviceGroups == nil {
		deviceGroups = []string{}
	}
	// The user's zone comes from the resolution the engine applies.
	var userLoc *time.Location
	if req.UserTZ != nil {
		if *req.UserTZ != "" {
			if userLoc = snapshot.LoadZone(*req.UserTZ); userLoc == nil {
				writeErr(w, http.StatusBadRequest, "user_tz must be an IANA time zone name such as Asia/Shanghai")
				return
			}
		}
	} else {
		userLoc = directory.Zone(userTZ, groups)
	}
	at := time.Now()
	if req.Time != "" {
		t, err := time.Parse(time.RFC3339, req.Time)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "time must be RFC3339")
			return
		}
		at = t
	}
	refs := policyRefs(cfg)
	engine := policy.New(cfg.Policies, refs)
	aps, err := model.NewAPIndex(cfg.AccessPoints)
	if err != nil {
		writeErr(w, 500, "invalid AP inventory")
		return
	}
	ap := aps.Resolve(device, req.APName, req.BSSID)
	preq := policy.Request{AccessPoint: ap.Name, AccessSite: ap.Site,
		Username: req.Username, UserGroups: groups, EndpointGroups: req.EndpointGroups, ADGroups: req.ADGroups,
		Device: device, DeviceEntry: entry, DeviceIP: req.DeviceIP, DeviceGroups: deviceGroups,
		Protocol: req.Protocol, SSID: req.SSID, RadiusSource: req.RadiusSource, RadiusMethod: req.RadiusMethod, NASPortType: req.NASPortType, AccessType: req.AccessType, Time: at, UserLoc: userLoc,
	}
	res := policy.Result{Chain: []policy.Step{}}
	if endpointStatus != "unavailable" {
		res = engine.Evaluate(preq)
	}
	cmdAllowed := nil2false(req.Cmd != "" && engine.AllowCommand(res, req.Cmd))
	response := map[string]any{
		"allowed":         res.Allowed,
		"policy":          res.PolicyName,
		"access_type":     model.ReportedAccessType(req.AccessType, res.Outputs.AccessType),
		"outputs":         res.Outputs,
		"chain":           res.Chain,
		"command_allowed": cmdAllowed,
		"skipped_rules":   engine.Skipped,
	}
	if mab {
		response["endpoint_status"] = endpointStatus
	}
	writeJSON(w, http.StatusOK, response)
}

func nil2false(b bool) any { return b }

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &limit); err != nil || n != 1 || limit < 1 || limit > 500 {
			writeErr(w, http.StatusBadRequest, "limit must be 1..500")
			return
		}
	}
	aud, ok := s.Store.(interface {
		LookupAudit(ctx context.Context, limit int) ([]store.AuditEntryRow, error)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "audit not available")
		return
	}
	rows, err := aud.LookupAudit(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "audit lookup failed")
		return
	}
	if rows == nil {
		rows = []store.AuditEntryRow{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": rows})
}

func (s *Server) handleStats(w http.ResponseWriter, r *http.Request) {
	st, ok := s.Store.(interface {
		LoadStats(ctx context.Context) (store.Stats, error)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "stats not available")
		return
	}
	stats, err := st.LoadStats(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "stats failed")
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request) {
	if s.Limiter == nil {
		writeErr(w, http.StatusNotImplemented, "rate limiter not configured")
		return
	}
	name := r.PathValue("username")
	s.Limiter.Unlock(r.Context(), name)
	s.audit(r, "user.unlock", map[string]any{"username": name})
	writeJSON(w, http.StatusOK, map[string]string{"status": "unlocked", "username": name})
}

func (s *Server) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.NewPassword) < 8 {
		writeErr(w, http.StatusBadRequest, "new password must be at least 8 characters")
		return
	}
	username := currentUser(r)
	acct, err := s.Store.LookupAdmin(r.Context(), username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	if !identity.Verify(acct.Hash, req.OldPassword) {
		writeErr(w, http.StatusForbidden, "current password incorrect")
		return
	}
	hash, err := identity.Hash(req.NewPassword)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "hash failed")
		return
	}
	// Invalidate all other sessions of this admin (force re-login).
	if err := s.Store.UpdateAdminPassword(r.Context(), username, hash); err != nil {
		writeErr(w, http.StatusInternalServerError, "update failed")
		return
	}
	s.audit(r, "admin.password_change", map[string]any{"username": username})
	writeJSON(w, http.StatusOK, map[string]string{"status": "changed"})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, http.StatusForbidden, "需要管理员权限")
		return
	}
	doc, err := s.exportDocument(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	s.audit(r, "config.export", nil)
	writeJSON(w, http.StatusOK, doc)
}

func (s *Server) handleImport(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, http.StatusForbidden, "administrator required")
		return
	}
	var body configBackupDocument
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(body.Config.Users) == 0 && len(body.Config.Policies) == 0 && len(body.Config.DirectoryUsers) == 0 && (len(body.Config.Devices) == 0 || body.ExportedAt.IsZero() || body.Version <= 0) {
		writeErr(w, http.StatusBadRequest, "config appears empty: no users or policies")
		return
	}
	for _, src := range body.Config.IdentitySources {
		if err := validateDirectoryCA(src.CACert); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := src.ValidateDirectoryTransport(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	refs := policyRefs(body.Config)
	for _, p := range body.Config.Policies {
		if p.Match.UsesEndpointGroups() {
			p.Enabled = true
			if skipped := policy.New([]model.Policy{p}, refs).Skipped; len(skipped) > 0 {
				writeErr(w, http.StatusBadRequest, strings.Join(skipped, "; "))
				return
			}
		}
	}
	if p := body.Config.Portal; p != nil {
		if err := p.Validate(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if site := body.Config.Site; site != nil && len(site.PortalPasses) > 0 {
		writeErr(w, http.StatusBadRequest, "不能通过配置导入预发访客账号，请在对应站点创建")
		return
	}
	imp, ok := s.Store.(interface {
		ImportConfig(ctx context.Context, cfg model.Config) error
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "import not available")
		return
	}
	if err := imp.ImportConfig(r.Context(), body.Config); err != nil {
		if trialError(w, err) {
			return
		}
		if errors.Is(err, store.ErrEndpointPolicyGroup) || errors.Is(err, store.ErrGroupCycle) || errors.Is(err, store.ErrGroupParent) ||
			errors.Is(err, store.ErrPortalEndpointGroup) || errors.Is(err, store.ErrPortalMailbox) || errors.Is(err, store.ErrPortalSponsor) || errors.Is(err, store.ErrPortalLoginGroup) || errors.Is(err, store.ErrPortalGateway) || errors.Is(err, store.ErrRestoreWouldClear) {
			mapStoreErr(w, err, "backup")
			return
		}
		writeErr(w, http.StatusInternalServerError, "import failed: "+err.Error())
		return
	}
	s.audit(r, "config.import", map[string]any{
		"users": len(body.Config.Users), "devices": len(body.Config.Devices),
		"policies": len(body.Config.Policies),
	})
	s.configChanged(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   "imported",
		"users":    len(body.Config.Users),
		"devices":  len(body.Config.Devices),
		"policies": len(body.Config.Policies),
	})
}

func (s *Server) handleSessionTimeline(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "session id required")
		return
	}
	tl, ok := s.Store.(interface {
		LookupSessionDetail(ctx context.Context, sessionID string) (*store.SessionDetail, error)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "session detail not available")
		return
	}
	detail, err := tl.LookupSessionDetail(r.Context(), id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "lookup failed")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleReport(w http.ResponseWriter, r *http.Request) {
	hours := 168 // 7 days default
	if v := r.URL.Query().Get("hours"); v != "" {
		fmt.Sscanf(v, "%d", &hours)
	}
	if hours < 1 || hours > 8760 {
		hours = 168
	}
	rep, ok := s.Store.(interface {
		LoadReport(ctx context.Context, hours int) (store.ReportSummary, error)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "reports not available")
		return
	}
	summary, err := rep.LoadReport(r.Context(), hours)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "report failed")
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

// Compile-time proof that the PostgreSQL store satisfies AdminStore.
var _ AdminStore = (*store.PG)(nil)

// normalizeSourceType validates the source kind and fills the default
// login filter: Active Directory matches sAMAccountName, generic LDAP uid.
func normalizeSourceType(t, filter string) (string, string) {
	if t == "ad" {
		if filter == "" {
			filter = identity.DefaultADFilter
		}
		return "ad", filter
	}
	if filter == "" {
		filter = "(uid=%s)"
	}
	return "ldap", filter
}
