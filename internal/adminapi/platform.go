package adminapi

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"halocta/internal/coa"
	"halocta/internal/compliance"
	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/snapshot"
	"halocta/internal/store"
)

// Built-in roles retain the fixed management permission levels. Delegated
// roles have independent action and resource checks in roles.go.
var rolePerms = map[string]map[string]bool{
	"super_admin":  {"read": true, "config": true, "admin": true, "ops": true},
	"admin":        {"read": true, "config": true, "admin": true, "ops": true}, // legacy bootstrap name
	"policy_admin": {"read": true, "config": true, "ops": true},
	"operator":     {"read": true, "ops": true},
	"auditor":      {"read": true},
}

// writePerm classifies a mutating request. Everything not listed is admin
// only (default-deny for management-plane changes).
func writePerm(r *http.Request) string {
	p := strings.TrimPrefix(r.URL.Path, "/v1/")
	if p == "certificate-requests" || p == "certificate-requests/prepare" || (strings.HasPrefix(p, "certificate-requests/") && strings.HasSuffix(p, "/decision")) {
		return "read"
	}
	switch p {
	case "logout", "password", "policies/test", "portal/page-preview", "keys/generate":
		// Only POST runs the simulator. Other methods may address a named policy.
		if r.Method == http.MethodPost {
			return "" // self-service / simulation: any authenticated role
		}
	case "compliance/run":
		return "config" // the policy itself, and the account profiles, stay admin-only
	}
	switch strings.Split(p, "/")[0] {
	case "policies", "command-sets", "tacacs-profiles", "radius-profiles",
		"time-ranges", "devices", "access-points", "endpoints":
		return "config"
	case "lockout", "sessions":
		return "ops"
	default:
		return "admin"
	}
}

// isSuper reports whether the role carries full management rights.
func isSuper(role string) bool { return role == "super_admin" || role == "admin" }

func roleAllowed(role, perm string) bool {
	if perm == "" {
		return true
	}
	return rolePerms[role][perm]
}

// adminStore is the optional management-account extension of AdminStore.
type adminStore interface {
	ListAdmins(ctx context.Context) ([]store.AdminAccount, error)
	UpsertAdminAccount(ctx context.Context, username, hash, role string) error
	DeleteAdminAccount(ctx context.Context, username string) error
}

func (s *Server) adminLister() adminStore {
	if a, ok := s.Store.(adminStore); ok {
		return a
	}
	return nil
}

// registerPlatform mounts the management-plane routes: admins, roles,
// certificates, groups, log targets, settings, session kill and identity
// source testing.
func (s *Server) registerPlatform() {
	s.registerEnrollment()
	m := s.mux
	m.HandleFunc("GET /v1/roles", s.auth(s.handleRoles))
	for _, route := range []string{"GET /v1/admin-roles", "POST /v1/admin-roles", "PUT /v1/admin-roles/{id}", "DELETE /v1/admin-roles/{id}"} {
		m.HandleFunc(route, s.auth(s.handleAdminRoles))
	}
	m.HandleFunc("GET /v1/admins", s.auth(s.handleAdminList))
	m.HandleFunc("POST /v1/admins", s.objectWrite(s.handleAdminUpsert))
	m.HandleFunc("PUT /v1/admins/{username}", s.objectWrite(s.handleAdminUpsert))
	m.HandleFunc("DELETE /v1/admins/{username}", s.auth(s.handleAdminDelete))

	m.HandleFunc("GET /v1/certificates", s.auth(s.handleCertList))
	m.HandleFunc("POST /v1/certificates", s.objectWrite(s.handleCertImport))
	m.HandleFunc("POST /v1/certificates/generate", s.objectWrite(s.handleCertGenerate))
	m.HandleFunc("POST /v1/certificates/sign", s.objectWrite(s.handleCertSign))
	m.HandleFunc("DELETE /v1/certificates/{name}", s.auth(s.handleCertDelete))

	m.HandleFunc("GET /v1/groups/{kind}", s.auth(s.handleGroupList))
	m.HandleFunc("POST /v1/groups/{kind}", s.objectWrite(s.handleGroupUpsert))
	// Editing an existing group PUTs its own path; without this route the
	// editor's save was answered with 405 for every group flavor.
	m.HandleFunc("PUT /v1/groups/{kind}/{name}", s.objectWrite(s.handleGroupUpsert))
	m.HandleFunc("DELETE /v1/groups/{kind}/{name}", s.auth(s.handleGroupDelete))

	m.HandleFunc("GET /v1/log-targets", s.auth(s.handleLogTargetList))
	m.HandleFunc("POST /v1/log-targets", s.objectWrite(s.handleLogTargetUpsert))
	m.HandleFunc("PUT /v1/log-targets/{name}", s.objectWrite(s.handleLogTargetUpsert))
	m.HandleFunc("DELETE /v1/log-targets/{name}", s.auth(s.handleLogTargetDelete))

	m.HandleFunc("POST /v1/portal/deployment", s.auth(s.portalDeployment))
	m.HandleFunc("GET /v1/system/domains", s.auth(s.systemDomains))
	m.HandleFunc("PUT /v1/system/domains", s.auth(s.systemDomains))
	m.HandleFunc("GET /v1/portal/device-profiles", s.auth(s.portalDeviceProfiles))
	m.HandleFunc("POST /v1/portal/page-preview", s.auth(s.handlePortalPagePreview))
	m.HandleFunc("GET /v1/settings/{section}", s.auth(s.handleSettingGet))
	m.HandleFunc("PUT /v1/settings/{section}", s.auth(s.handleSettingPut))
	m.HandleFunc("PATCH /v1/settings/{section}", s.auth(s.handleSettingPut))

	m.HandleFunc("DELETE /v1/sessions/{protocol}/{id}", s.auth(s.handleSessionKill))
	m.HandleFunc("GET /v1/session-disconnects/{id}", s.auth(s.handleDisconnectResult))
	m.HandleFunc("POST /v1/identity-sources/{name}/test", s.auth(s.handleSourceTest))
	m.HandleFunc("POST /v1/identity-sources/{name}/search", s.auth(s.handleSourceSearch))
	m.HandleFunc("POST /v1/identity-sources/test", s.auth(s.handleSourceTestAdHoc))

	m.HandleFunc("GET /v1/policy-hits", s.auth(s.handlePolicyHits))
	m.HandleFunc("GET /v1/alerts", s.auth(s.handleAlerts))
	m.HandleFunc("POST /v1/admin-access/probe", s.auth(s.handleAdminProbe))
	m.HandleFunc("GET /v1/authzlog", s.auth(s.handleAuthzLog))
	m.HandleFunc("PUT /v1/identity-order", s.auth(s.handleIdentityOrder))
	m.HandleFunc("GET /v1/identity-sequences", s.auth(s.handleSeqList))
	m.HandleFunc("POST /v1/identity-sequences", s.objectWrite(s.handleSeqUpsert))
	m.HandleFunc("DELETE /v1/identity-sequences/{name}", s.auth(s.handleSeqDelete))
}

// ── identity sequences ──

func (s *Server) seqStore() interface {
	ListIdentitySequences(ctx context.Context) ([]model.IdentitySequence, error)
	UpsertIdentitySequence(ctx context.Context, seq model.IdentitySequence) error
	DeleteIdentitySequence(ctx context.Context, name string) error
} {
	if q, ok := s.Store.(interface {
		ListIdentitySequences(ctx context.Context) ([]model.IdentitySequence, error)
		UpsertIdentitySequence(ctx context.Context, seq model.IdentitySequence) error
		DeleteIdentitySequence(ctx context.Context, name string) error
	}); ok {
		return q
	}
	return nil
}

func (s *Server) handleIdentityOrder(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Sources  []string `json:"sources"`
		Sequence string   `json:"sequence"`
		Version  *int64   `json:"expected_version"`
	}
	if err := decode(r, &request); err != nil || request.Version == nil || *request.Version < 0 || (request.Sequence == "") == (request.Sources == nil) || (request.Sources != nil && len(request.Sources) == 0) {
		writeErr(w, 400, "expected_version and either a sequence name or a source order are required")
		return
	}
	db, ok := s.Store.(interface {
		SetIdentityOrder(context.Context, int64, string, []string) (string, error)
	})
	if !ok {
		writeErr(w, 501, "identity order store not configured")
		return
	}
	name, err := db.SetIdentityOrder(r.Context(), *request.Version, request.Sequence, request.Sources)
	if err != nil {
		mapStoreErr(w, err, "identity order")
		return
	}
	s.audit(r, "identity_sequence.activate", map[string]any{"name": name, "sources": request.Sources})
	s.configChanged(r)
	writeJSON(w, 200, map[string]any{"name": name, "config_version": *request.Version + 1})
}

func (s *Server) handleSeqList(w http.ResponseWriter, r *http.Request) {
	q := s.seqStore()
	if q == nil {
		writeErr(w, http.StatusNotImplemented, "sequence store not configured")
		return
	}
	list, err := q.ListIdentitySequences(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "sequence list failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"identity_sequences": list})
}

func (s *Server) handleSeqUpsert(w http.ResponseWriter, r *http.Request) {
	q := s.seqStore()
	if q == nil {
		writeErr(w, http.StatusNotImplemented, "sequence store not configured")
		return
	}
	var req struct {
		model.IdentitySequence
		Expected *int64 `json:"expected_version"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	seq := req.IdentitySequence
	if strings.TrimSpace(seq.Name) == "" || len(seq.Sources) == 0 {
		writeErr(w, http.StatusBadRequest, "name and at least one source are required")
		return
	}
	var err error
	if req.Expected != nil {
		db, ok := s.Store.(interface {
			SaveIdentitySequence(context.Context, model.IdentitySequence, *int64) error
		})
		if !ok {
			writeErr(w, 501, "versioned sequence edits unavailable")
			return
		}
		err = db.SaveIdentitySequence(r.Context(), seq, req.Expected)
	} else {
		err = q.UpsertIdentitySequence(r.Context(), seq)
	}
	if err != nil {
		mapStoreErr(w, err, "identity sequence")
		return
	}
	s.audit(r, "identity_sequence.upsert", map[string]any{"name": seq.Name})
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, seq)
}

func (s *Server) handleSeqDelete(w http.ResponseWriter, r *http.Request) {
	q := s.seqStore()
	if q == nil {
		writeErr(w, http.StatusNotImplemented, "sequence store not configured")
		return
	}
	if err := q.DeleteIdentitySequence(r.Context(), r.PathValue("name")); err != nil {
		mapStoreErr(w, err, "identity sequence")
		return
	}
	s.audit(r, "identity_sequence.delete", map[string]any{"name": r.PathValue("name")})
	s.configChanged(r)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": r.PathValue("name")})
}

// ── roles ──

func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": rolePerms})
}

// ── admins ──

type adminView struct {
	store.AdminScope
	RoleName string `json:"role_name,omitempty"`
	Username string `json:"username"`
	Role     string `json:"role"`
	Source   string `json:"source"`
}

func (s *Server) handleAdminList(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	a := s.adminLister()
	if a == nil {
		writeErr(w, http.StatusNotImplemented, "admin store not configured")
		return
	}
	list, err := a.ListAdmins(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "admin list failed")
		return
	}
	scopes := map[string]store.AdminScope{}
	names := map[string]string{}
	if db, ok := s.Store.(roleStore); ok && slices.ContainsFunc(list, func(a store.AdminAccount) bool { return strings.HasPrefix(a.Role, "custom_") }) {
		roles, err := db.ListAdminRoles(r.Context())
		if err != nil {
			writeErr(w, 500, "administrator role lookup failed")
			return
		}
		for _, role := range roles {
			names[role.ID] = role.Name
		}
		scopes, err = db.AdminRoleBindings(r.Context())
		if err != nil {
			writeErr(w, 500, "administrator scope lookup failed")
			return
		}
	}
	out := make([]adminView, len(list))
	for i, acc := range list {
		out[i] = adminView{Username: acc.Username, Role: acc.Role, RoleName: names[acc.Role], Source: acc.Source, AdminScope: scopes[acc.Username]}
	}
	writeJSON(w, http.StatusOK, map[string]any{"admins": out})
}

func (s *Server) handleAdminUpsert(w http.ResponseWriter, r *http.Request) {
	a := s.adminLister()
	if a == nil {
		writeErr(w, http.StatusNotImplemented, "admin store not configured")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req struct {
		store.AdminScope
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if v := r.PathValue("username"); v != "" {
		req.Username = v
	}
	if req.Username == "" || req.Role == "" {
		writeErr(w, http.StatusBadRequest, "username and role are required")
		return
	}
	if req.Username == currentUser(r) && !isSuper(req.Role) {
		writeErr(w, http.StatusConflict, "请由其他系统管理员调整当前账号的角色")
		return
	}
	revision, err := s.validateScope(r, req.Role, req.AdminScope)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	hash := ""
	if req.Password != "" {
		if len(req.Password) < 8 {
			writeErr(w, http.StatusBadRequest, "password must be at least 8 bytes")
			return
		}
		h, err := identity.Hash(req.Password)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "hash failed")
			return
		}
		hash = h
	}
	if revision != 0 {
		db := s.Store.(roleStore)
		err = db.UpsertScopedAdminAccount(r.Context(), req.Username, hash, req.Role, req.AdminScope, revision)
	} else {
		err = a.UpsertAdminAccount(r.Context(), req.Username, hash, req.Role)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrRoleScope), errors.Is(err, store.ErrRoleRevision):
			roleError(w, err)
		case errors.Is(err, store.ErrNewAdminPassword):
			writeErr(w, http.StatusBadRequest, err.Error())
		case errors.Is(err, store.ErrLastLocalAdmin), errors.Is(err, store.ErrDirectoryAdmin):
			writeErr(w, http.StatusConflict, err.Error())
		default:
			mapStoreErr(w, err, "administrator")
		}
		return
	}
	s.audit(r, "admin.upsert", map[string]any{"username": req.Username, "role": req.Role, "revision": revision, "scope": req.AdminScope})
	writeJSON(w, http.StatusOK, map[string]any{"username": req.Username, "role": req.Role})
}

func (s *Server) handleAdminDelete(w http.ResponseWriter, r *http.Request) {
	a := s.adminLister()
	if a == nil {
		writeErr(w, http.StatusNotImplemented, "admin store not configured")
		return
	}
	name := r.PathValue("username")
	if name == currentUser(r) {
		writeErr(w, http.StatusBadRequest, "cannot delete your own account")
		return
	}
	if err := a.DeleteAdminAccount(r.Context(), name); err != nil {
		if errors.Is(err, store.ErrLastLocalAdmin) {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		mapStoreErr(w, err, "administrator")
		return
	}
	s.audit(r, "admin.delete", map[string]any{"username": name})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": name})
}

// ── certificates ──

func (s *Server) certStore() interface {
	ListCerts(ctx context.Context) ([]store.CertRecord, error)
	UpsertCert(ctx context.Context, c store.CertRecord) error
	DeleteCert(ctx context.Context, name string) error
} {
	if c, ok := s.Store.(interface {
		ListCerts(ctx context.Context) ([]store.CertRecord, error)
		UpsertCert(ctx context.Context, c store.CertRecord) error
		DeleteCert(ctx context.Context, name string) error
	}); ok {
		return c
	}
	return nil
}

func certStatus(notAfter time.Time) string {
	if time.Now().After(notAfter) {
		return "Expired"
	}
	if time.Until(notAfter) < 30*24*time.Hour {
		return "Expiring"
	}
	return "Valid"
}

func (s *Server) handleCertList(w http.ResponseWriter, r *http.Request) {
	c := s.certStore()
	if c == nil {
		writeErr(w, http.StatusNotImplemented, "certificate store not configured")
		return
	}
	list, err := c.ListCerts(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "certificate list failed")
		return
	}
	type certView struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Subject  string `json:"subject"`
		Issuer   string `json:"issuer"`
		NotAfter string `json:"not_after"`
		Status   string `json:"status"`
	}
	out := make([]certView, len(list))
	for i, cert := range list {
		out[i] = certView{
			Name: cert.Name, Type: cert.Type, Subject: cert.Subject, Issuer: cert.Issuer,
			NotAfter: cert.NotAfter.Format("2006-01-02"), Status: certStatus(cert.NotAfter),
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificates": out})
}

// handleCertImport stores a caller-supplied PEM certificate.
func (s *Server) handleCertImport(w http.ResponseWriter, r *http.Request) {
	c := s.certStore()
	if c == nil {
		writeErr(w, http.StatusNotImplemented, "certificate store not configured")
		return
	}
	var req struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		CertPEM string `json:"cert_pem"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	block, _ := pem.Decode([]byte(req.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		writeErr(w, http.StatusBadRequest, "cert_pem must be a PEM CERTIFICATE block")
		return
	}
	x, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "certificate parse failed: "+err.Error())
		return
	}
	rec := store.CertRecord{
		Name: req.Name, Type: req.Type, CertPEM: req.CertPEM,
		Subject: x.Subject.String(), Issuer: x.Issuer.String(), NotAfter: x.NotAfter,
	}
	if err := c.UpsertCert(r.Context(), rec); err != nil {
		mapStoreErr(w, err, "certificate")
		return
	}
	s.audit(r, "certificate.import", map[string]any{"name": req.Name, "type": req.Type})
	writeJSON(w, http.StatusOK, map[string]any{"name": req.Name, "status": certStatus(x.NotAfter)})
}

// handleCertGenerate mints a self-signed certificate. The private key is
// returned exactly once and never stored.
func (s *Server) handleCertGenerate(w http.ResponseWriter, r *http.Request) {
	c := s.certStore()
	if c == nil {
		writeErr(w, http.StatusNotImplemented, "certificate store not configured")
		return
	}
	var req struct {
		Name   string   `json:"name"`
		Type   string   `json:"type"`
		CN     string   `json:"cn"`
		Hosts  []string `json:"hosts"`
		Days   int      `json:"days"`
		Deploy bool     `json:"deploy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Name == "" || req.CN == "" {
		writeErr(w, http.StatusBadRequest, "name and cn are required")
		return
	}
	if req.Days <= 0 || req.Days > 3650 {
		req.Days = 825
	}
	isCA := req.Type == "ca"
	der, key, x, err := issueCert(req.CN, req.Days, isCA, req.Hosts, nil, nil)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "certificate generation failed: "+err.Error())
		return
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	// Only CAs persist their key (needed to sign); leaf keys leave once.
	storedKey := ""
	if isCA {
		enc, err := encryptKey(s.PKIPassphrase, keyPEM)
		if err == nil {
			storedKey = enc
		}
	}
	if err := c.UpsertCert(r.Context(), store.CertRecord{
		Name: req.Name, Type: req.Type, CertPEM: certPEM, KeyPEM: storedKey,
		Subject: x.Subject.String(), Issuer: x.Issuer.String(), NotAfter: x.NotAfter,
	}); err != nil {
		mapStoreErr(w, err, "certificate")
		return
	}
	deployed := ""
	if req.Deploy && s.CertOutDir != "" {
		if err := deployCert(s.CertOutDir, s.ReloadCmd, req.Name, certPEM, keyPEM); err != nil {
			writeErr(w, http.StatusInternalServerError, "certificate stored but deploy failed: "+err.Error())
			return
		}
		deployed = s.CertOutDir
	}
	s.audit(r, "certificate.generate", map[string]any{"name": req.Name, "cn": req.CN, "deployed": deployed})
	writeJSON(w, http.StatusOK, map[string]any{
		"name": req.Name, "cert_pem": certPEM, "key_pem": keyPEM,
		"not_after": x.NotAfter.Format("2006-01-02"), "deployed_to": deployed,
	})
}

func (s *Server) handleCertDelete(w http.ResponseWriter, r *http.Request) {
	c := s.certStore()
	if c == nil {
		writeErr(w, http.StatusNotImplemented, "certificate store not configured")
		return
	}
	name := r.PathValue("name")
	var err error
	if condition := r.Header.Get("If-Match"); condition != "" {
		fingerprint := strings.Trim(condition, `"`)
		decoded, parseErr := hex.DecodeString(fingerprint)
		if parseErr != nil || len(decoded) != 32 {
			writeErr(w, 400, "invalid certificate fingerprint")
			return
		}
		db, ok := s.Store.(interface {
			DeleteCertificateIfMatch(context.Context, string, string) error
		})
		if !ok {
			writeErr(w, 501, "conditional certificate deletion unavailable")
			return
		}
		err = db.DeleteCertificateIfMatch(r.Context(), name, fingerprint)
	} else {
		err = c.DeleteCert(r.Context(), name)
	}
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, 404, "证书已不存在")
		case errors.Is(err, store.ErrEnrollmentConflict):
			writeErr(w, 412, "证书已变更，请刷新并重新确认")
		case errors.Is(err, store.ErrCertificateInUse):
			writeErr(w, 409, err.Error())
		default:
			writeErr(w, 500, "certificate delete failed")
		}
		return
	}
	s.audit(r, "certificate.delete", map[string]any{"name": r.PathValue("name")})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": r.PathValue("name")})
}

// ── groups ──

func (s *Server) groupStore() interface {
	ListGroups(ctx context.Context, kind string) ([]store.GroupRecord, error)
	UpsertGroup(ctx context.Context, kind string, g store.GroupRecord) error
	DeleteGroup(ctx context.Context, kind, name string) error
} {
	if g, ok := s.Store.(interface {
		ListGroups(ctx context.Context, kind string) ([]store.GroupRecord, error)
		UpsertGroup(ctx context.Context, kind string, g store.GroupRecord) error
		DeleteGroup(ctx context.Context, kind, name string) error
	}); ok {
		return g
	}
	return nil
}

func (s *Server) handleGroupList(w http.ResponseWriter, r *http.Request) {
	g := s.groupStore()
	if g == nil {
		writeErr(w, http.StatusNotImplemented, "group store not configured")
		return
	}
	kind := r.PathValue("kind")
	if kind != "device" && kind != "endpoint" && kind != "user" {
		writeErr(w, http.StatusBadRequest, "kind must be user, device or endpoint")
		return
	}
	list, err := g.ListGroups(r.Context(), kind)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "group list failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"groups": list})
}

func (s *Server) handleGroupUpsert(w http.ResponseWriter, r *http.Request) {
	g := s.groupStore()
	if g == nil {
		writeErr(w, http.StatusNotImplemented, "group store not configured")
		return
	}
	kind := r.PathValue("kind")
	if kind != "device" && kind != "endpoint" && kind != "user" {
		writeErr(w, http.StatusBadRequest, "kind must be user, device or endpoint")
		return
	}
	var rec store.GroupRecord
	if err := decode(r, &rec); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(rec.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	if name := r.PathValue("name"); name != "" && name != rec.Name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if kind == "endpoint" && !model.ValidEndpointGroupName(rec.Name) {
		writeErr(w, http.StatusBadRequest, "终端组名称不能包含控制字符或首尾空格")
		return
	}
	tz, ok := cleanTimeZone(rec.TZ)
	if !ok {
		writeErr(w, http.StatusBadRequest, "tz must be an IANA time zone name such as Asia/Shanghai")
		return
	}
	if kind != "user" && tz != "" {
		writeErr(w, http.StatusBadRequest, "only user groups have a time zone")
		return
	}
	rec.TZ = tz
	if (len(rec.ADChanges) > 0 || rec.CreateOnly) && kind != "user" {
		writeErr(w, 400, "AD group changes require a user group")
		return
	}
	for _, change := range rec.ADChanges {
		if _, ok := identity.ADGroupFromDN(change.DN); !ok || change.Source == "" {
			writeErr(w, 400, "invalid AD group reference")
			return
		}
	}
	rec.UpdateOnly = kind == "user" && r.PathValue("name") != ""
	if err := g.UpsertGroup(r.Context(), kind, rec); err != nil {
		if errors.Is(err, store.ErrGroupExists) {
			writeErr(w, 409, "group already exists")
			return
		}
		mapStoreErr(w, err, "group or AD source")
		return
	}
	s.audit(r, "group.upsert", map[string]any{"kind": kind, "name": rec.Name})
	if kind == "user" || kind == "endpoint" {
		s.configChanged(r)
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	g := s.groupStore()
	if g == nil {
		writeErr(w, http.StatusNotImplemented, "group store not configured")
		return
	}
	kind := r.PathValue("kind")
	if kind != "device" && kind != "endpoint" && kind != "user" {
		writeErr(w, http.StatusBadRequest, "kind must be user, device or endpoint")
		return
	}
	if kind == "endpoint" && s.refuseIfReferenced(w, r, "endpoint_group", r.PathValue("name")) {
		return
	}
	if err := g.DeleteGroup(r.Context(), kind, r.PathValue("name")); err != nil {
		mapStoreErr(w, err, "group")
		return
	}
	s.audit(r, "group.delete", map[string]any{"kind": kind, "name": r.PathValue("name")})
	if kind == "user" || kind == "endpoint" {
		s.configChanged(r) // see handleGroupUpsert
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": r.PathValue("name")})
}

// ── log targets ──

func (s *Server) logTargetStore() interface {
	ListLogTargets(ctx context.Context) ([]store.LogTargetRecord, error)
	UpsertLogTarget(ctx context.Context, t store.LogTargetRecord) error
	DeleteLogTarget(ctx context.Context, name string) error
} {
	if lt, ok := s.Store.(interface {
		ListLogTargets(ctx context.Context) ([]store.LogTargetRecord, error)
		UpsertLogTarget(ctx context.Context, t store.LogTargetRecord) error
		DeleteLogTarget(ctx context.Context, name string) error
	}); ok {
		return lt
	}
	return nil
}

func (s *Server) handleLogTargetList(w http.ResponseWriter, r *http.Request) {
	lt := s.logTargetStore()
	if lt == nil {
		writeErr(w, http.StatusNotImplemented, "log target store not configured")
		return
	}
	list, err := lt.ListLogTargets(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "log target list failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"log_targets": list})
}

func (s *Server) handleLogTargetUpsert(w http.ResponseWriter, r *http.Request) {
	lt := s.logTargetStore()
	if lt == nil {
		writeErr(w, http.StatusNotImplemented, "log target store not configured")
		return
	}
	var rec store.LogTargetRecord
	// Enabled defaults to true when the caller omits it (a missing bool in
	// JSON cannot be told apart from false, so read it through a pointer).
	var body struct {
		store.LogTargetRecord
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rec = body.LogTargetRecord
	if id := r.PathValue("name"); id != "" && id != rec.Name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if rec.Name == "" || rec.Host == "" {
		writeErr(w, http.StatusBadRequest, "name and host are required")
		return
	}
	if rec.Port < 0 || rec.Port > 65535 {
		writeErr(w, http.StatusBadRequest, "port must be between 1 and 65535")
		return
	}
	if rec.Port == 0 {
		rec.Port = 514
	}
	if rec.Transport == "" {
		rec.Transport = "udp"
	}
	rec.Transport = strings.ToLower(rec.Transport)
	if rec.Transport != "udp" && rec.Transport != "tcp" {
		writeErr(w, http.StatusBadRequest, "transport must be udp or tcp")
		return
	}
	if rec.Severity == "" {
		rec.Severity = "info"
	}
	rec.Severity = strings.ToLower(rec.Severity)
	switch rec.Severity {
	case "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug":
	default:
		writeErr(w, http.StatusBadRequest, "unknown syslog severity")
		return
	}
	rec.Enabled = body.Enabled == nil || *body.Enabled
	if err := lt.UpsertLogTarget(r.Context(), rec); err != nil {
		mapStoreErr(w, err, "log target")
		return
	}
	s.audit(r, "logtarget.upsert", map[string]any{"name": rec.Name, "host": rec.Host})
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleLogTargetDelete(w http.ResponseWriter, r *http.Request) {
	lt := s.logTargetStore()
	if lt == nil {
		writeErr(w, http.StatusNotImplemented, "log target store not configured")
		return
	}
	if err := lt.DeleteLogTarget(r.Context(), r.PathValue("name")); err != nil {
		writeErr(w, http.StatusInternalServerError, "log target delete failed")
		return
	}
	s.audit(r, "logtarget.delete", map[string]any{"name": r.PathValue("name")})
	writeJSON(w, http.StatusOK, map[string]any{"deleted": r.PathValue("name")})
}

// ── settings ──

func (s *Server) settingStore() interface {
	GetSetting(ctx context.Context, section string) (json.RawMessage, error)
	PutSetting(ctx context.Context, section string, v json.RawMessage) error
} {
	if st, ok := s.Store.(interface {
		GetSetting(ctx context.Context, section string) (json.RawMessage, error)
		PutSetting(ctx context.Context, section string, v json.RawMessage) error
	}); ok {
		return st
	}
	return nil
}

var settingSections = map[string]bool{"backup": true, "mfa-protocols": true, "portal-page": true, "portal": true, "radius": true, "tacacs": true, "general": true, "logging": true, "identity": true, "admin": true}

func (s *Server) handleSettingGet(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("section") == "admin" && !certAdmin(r) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	st := s.settingStore()
	if st == nil {
		writeErr(w, http.StatusNotImplemented, "settings store not configured")
		return
	}
	section := r.PathValue("section")
	if !settingSections[section] {
		writeErr(w, http.StatusBadRequest, "unknown settings section")
		return
	}
	if section == "backup" && !certAdmin(r) {
		writeErr(w, 403, "administrator required")
		return
	}
	v, err := st.GetSetting(r.Context(), section)
	if errors.Is(err, store.ErrNotFound) {
		v, err = json.RawMessage("{}"), nil
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "settings read failed")
		return
	}
	if section == "portal" && !certAdmin(r) {
		// The individual approval list is only needed by administrators
		// configuring the Portal. Preserve unrelated settings for read-only views.
		var settings model.PortalSettings
		if err := json.Unmarshal(v, &settings); err != nil {
			writeErr(w, 500, "settings read failed")
			return
		}
		if _, portals, custom := customScope(r); custom {
			writeJSON(w, 200, map[string]any{"section": section, "value": delegatedPortalSettings(settings, portals)})
			return
		}
		v, _ = json.Marshal(portalWithoutApproverLists(&settings))
	}
	result := map[string]any{"section": section, "value": v}
	if section == "backup" {
		result["configured"] = s.backupDir != ""
		result["timezone"] = time.Now().Format("MST -07:00")
		if s.backupDir != "" {
			files, err := scheduledFiles(s.backupDir)
			if err != nil && !os.IsNotExist(err) {
				result["directory_error"] = true
			}
			if len(files) > 0 {
				result["latest"] = filepath.Base(files[len(files)-1])
			}
		}
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleSettingPut(w http.ResponseWriter, r *http.Request) {
	st := s.settingStore()
	if st == nil {
		writeErr(w, http.StatusNotImplemented, "settings store not configured")
		return
	}
	section := r.PathValue("section")
	if !settingSections[section] {
		writeErr(w, http.StatusBadRequest, "unknown settings section")
		return
	}
	if section == "portal" {
		r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	} else if r.Method == http.MethodPatch || section == "portal-page" || section == "backup" {
		r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	}
	var v json.RawMessage
	if err := decode(r, &v); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if section == "backup" {
		if !certAdmin(r) {
			writeErr(w, 403, "administrator required")
			return
		}
		if _, err := parseBackupSettings(v); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if section == "admin" {
		var auth adminAuthSettings
		if json.Unmarshal(v, &auth) != nil || string(v) == "null" || auth.DefaultRole != "" && !validRole(auth.DefaultRole) {
			writeErr(w, 400, "请选择有效的内置管理角色")
			return
		}
		for _, mapping := range []map[string]string{auth.UserRoles, auth.GroupRoles} {
			for principal, role := range mapping {
				if strings.TrimSpace(principal) == "" || !validRole(role) {
					writeErr(w, 400, "目录用户或组必须关联有效的内置管理角色")
					return
				}
			}
		}
	}
	if section == "general" {
		var fields map[string]json.RawMessage
		if json.Unmarshal(v, &fields) != nil || fields == nil {
			writeErr(w, http.StatusBadRequest, "expected a JSON object")
			return
		}
	}
	if r.Method == http.MethodPatch {
		var fields map[string]json.RawMessage
		if json.Unmarshal(v, &fields) != nil || len(fields) == 0 {
			writeErr(w, 400, "expected setting fields")
			return
		}
		for key, value := range fields {
			if string(value) == "null" || !(section == "mfa-protocols" && (key == "radius" || key == "tacacs") || section == "radius" && (key == "eap_ca" || key == "eap_server_names" || key == "vendor_dictionary" || key == "access_mappings")) {
				writeErr(w, 400, "unsupported protocol setting")
				return
			}
		}
		if value, ok := fields["eap_ca"]; ok {
			var name string
			if json.Unmarshal(value, &name) != nil {
				writeErr(w, 400, "invalid EAP CA")
				return
			}
			if name != "" {
				ca, key, err := s.storedCA(r.Context(), name)
				if err != nil || key == "" || !currentCA(ca) || time.Until(ca.NotAfter) < radiusMinCAValidity {
					writeErr(w, 400, "请选择当前可签发节点证书的 CA")
					return
				}
			}
		}
	}
	if section == "mfa-protocols" {
		var modes model.MFAProtocols
		if json.Unmarshal(v, &modes) != nil || modes == nil || modes.Validate() != nil {
			writeErr(w, 400, "invalid MFA protocol settings")
			return
		}
	}
	if section == "portal" {
		var settings model.PortalSettings
		if err := json.Unmarshal(v, &settings); err != nil {
			writeErr(w, 400, "invalid portal settings")
			return
		}
		s.originWrites.Lock()
		defer s.originWrites.Unlock()
		if code, err := s.preparePortalOrigins(r.Context(), &settings); err != nil {
			writeErr(w, code, err.Error())
			return
		}
		if err := settings.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if settings.AnyPortal(func(v model.PortalSettings) bool { return len(v.LoginGroups) > 0 }) {
			groups := s.groupStore()
			if groups == nil {
				writeErr(w, 503, "无法核对本地登录用户组")
				return
			}
			list, err := groups.ListGroups(r.Context(), "user")
			if err != nil {
				writeErr(w, 503, "无法核对本地登录用户组")
				return
			}
			known := make(map[string]bool, len(list))
			for _, group := range list {
				known[group.Name] = true
			}
			if settings.AnyPortal(func(v model.PortalSettings) bool {
				return slices.ContainsFunc(v.LoginGroups, func(name string) bool { return !known[name] })
			}) {
				writeErr(w, 400, store.ErrPortalLoginGroup.Error())
				return
			}
		}
		v, _ = json.Marshal(settings)
	}
	if section == "portal-page" {
		var settings model.PortalPage
		if err := json.Unmarshal(v, &settings); err != nil {
			writeErr(w, 400, "invalid portal page")
			return
		}
		if err := settings.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		v, _ = json.Marshal(settings)
	}
	if section == "radius" {
		if _, err := parseRadiusEAPSettings(v); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		var settings struct {
			Dictionary model.RadiusDictionary     `json:"vendor_dictionary"`
			Mappings   model.RadiusAccessMappings `json:"access_mappings"`
		}
		if err := json.Unmarshal(v, &settings); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if err := settings.Mappings.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if len(settings.Mappings) > 0 {
			cfg, _, err := s.Store.LoadConfig(r.Context())
			if err != nil {
				writeErr(w, 500, "config load failed")
				return
			}
			for _, mapping := range settings.Mappings {
				if !slices.ContainsFunc(cfg.Devices, func(d model.Device) bool {
					return d.Name == mapping.Device && d.IP == mapping.IP && d.RadiusSecret != "" &&
						d.AllowsProtocol("radius")
				}) {
					writeErr(w, 400, "请选择已启用 RADIUS 的单个设备地址")
					return
				}
			}
		}
		if err := settings.Dictionary.Validate(); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if r.Method == http.MethodPatch {
		merger, ok := s.Store.(interface {
			MergeSetting(context.Context, string, json.RawMessage) (json.RawMessage, error)
		})
		if !ok {
			writeErr(w, 501, "partial settings update unavailable")
			return
		}
		var err error
		v, err = merger.MergeSetting(r.Context(), section, v)
		if err != nil {
			writeErr(w, 500, "settings write failed")
			return
		}
	} else if writer, ok := st.(interface {
		PutPortalSettings(context.Context, json.RawMessage) (json.RawMessage, error)
	}); section == "portal" && ok {
		var err error
		v, err = writer.PutPortalSettings(r.Context(), v)
		if mapStoreErr(w, err, "portal") {
			return
		}
	} else if err := st.PutSetting(r.Context(), section, v); err != nil {
		mapStoreErr(w, err, "settings")
		return
	}
	s.audit(r, "settings.put", map[string]any{"section": section})
	if section != "backup" && section != "admin" {
		s.configChanged(r)
	}
	response := map[string]any{"section": section, "value": v}
	if section == "portal" {
		var saved model.PortalSettings
		if json.Unmarshal(v, &saved) == nil {
			scopes := make(map[string]string, len(saved.Portals))
			for _, profile := range saved.Portals {
				scopes[profile.PortalPath] = profile.AppScope
			}
			response["app_scopes"] = scopes
		}
	}
	writeJSON(w, http.StatusOK, response)
}

// ── session kill ──

func (s *Server) handleSessionKill(w http.ResponseWriter, r *http.Request) {
	protocol, id := r.PathValue("protocol"), r.PathValue("id")
	if protocol == "radius" {
		if siteID, ok := strings.CutPrefix(id, "site:"); ok {
			s.queueSiteDisconnect(w, r, siteID)
			return
		}
	}
	killer, ok := s.Sessions.(interface {
		Stop(ctx context.Context, protocol, id string)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "session termination not supported")
		return
	}
	// RADIUS sessions get a real CoA Disconnect (RFC 5176) before the
	// registry entry drops; the device secret comes from its config entry.
	coaErr := ""
	if protocol == "radius" {
		if entries, err := s.Sessions.List(r.Context()); err == nil {
			for _, e := range entries {
				if e.ID != id || e.Protocol != "radius" {
					continue
				}
				cfg, _, err := s.Store.LoadConfig(r.Context())
				if err != nil {
					break
				}
				for _, d := range cfg.Devices {
					if d.IP == e.NAS || strings.HasPrefix(d.IP, e.NAS+"/") {
						if err := coa.Disconnect(e.NAS, d.RadiusSecret, e.Username, e.ID); err != nil {
							coaErr = err.Error()
						}
						break
					}
				}
				break
			}
		}
	}

	killer.Stop(r.Context(), protocol, id)
	s.audit(r, "session.kill", map[string]any{
		"protocol": protocol, "id": id, "coa_error": coaErr,
	})
	writeJSON(w, http.StatusOK, map[string]any{"terminated": id, "coa_error": coaErr})
}

// ── identity source test ──

// sourceTestBody is an ad-hoc source plus optional credential check.
type sourceTestBody struct {
	model.IdentitySource
	TestUsername  string `json:"test_username"`
	TestPassword  string `json:"test_password"`
	TransportOnly bool   `json:"transport_only"`
}

// handleSourceTestAdHoc diagnoses an UNSAVED source configuration (the
// test button inside the add/edit form). Nothing is persisted.
func (s *Server) handleSourceTestAdHoc(w http.ResponseWriter, r *http.Request) {
	var body sourceTestBody
	if err := decode(r, &body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := validateDirectoryCA(body.CACert); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.TransportOnly {
		if body.BindDN != "" || body.BindPassword != "" || body.TestUsername != "" || body.TestPassword != "" {
			writeErr(w, http.StatusBadRequest, "TLS verification accepts only directory endpoints and trust settings")
			return
		}
		src := model.IdentitySource{Type: body.Type, URL: body.URL, Servers: body.Servers, StartTLS: body.StartTLS, CACert: body.CACert}
		if src.Type != "" && src.Type != "ldap" && src.Type != "ad" {
			writeErr(w, http.StatusBadRequest, "TLS verification requires an LDAP or AD directory")
			return
		}
		if err := src.ValidateDirectoryTransport(); err != nil || !src.HasDirectoryTLS() {
			writeErr(w, http.StatusBadRequest, "TLS verification requires a valid directory configuration with an LDAPS or StartTLS endpoint")
			return
		}
		result, steps := identity.ProbeDirectoryTLS(r.Context(), src)
		s.audit(r, "identity_source.test", map[string]any{"url": src.URL, "ad_hoc": true, "transport_only": true})
		writeJSON(w, http.StatusOK, map[string]any{"ok": result != nil, "steps": steps, "tls": result})
		return
	}
	if err := body.ValidateDirectoryTransport(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	steps := identity.Diagnose(r.Context(), body.IdentitySource, body.TestUsername, body.TestPassword)
	s.audit(r, "identity_source.test", map[string]any{"url": body.URL, "ad_hoc": true})
	writeJSON(w, http.StatusOK, map[string]any{"ok": allStepsOK(steps), "steps": steps})
}

// handleSourceTest diagnoses a SAVED source. test_username/test_password
// in the body add a credential check.
func (s *Server) handleSourceTest(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	var src *model.IdentitySource
	for i := range cfg.IdentitySources {
		if cfg.IdentitySources[i].Name == name {
			src = &cfg.IdentitySources[i]
			break
		}
	}
	if src == nil {
		writeErr(w, http.StatusNotFound, "identity source not found")
		return
	}
	var body sourceTestBody
	_ = decode(r, &body)
	steps := identity.Diagnose(r.Context(), *src, body.TestUsername, body.TestPassword)
	s.audit(r, "identity_source.test", map[string]any{"name": name})
	writeJSON(w, http.StatusOK, map[string]any{"ok": allStepsOK(steps), "steps": steps})
}

func allStepsOK(steps []identity.Step) bool {
	for _, st := range steps {
		if !st.OK {
			return false
		}
	}
	return len(steps) > 0
}

// deployCert writes the generated pair into the service certificate
// directory (cert 0644, key 0600) and signals the service to reload.
func deployCert(dir, reloadCmd, name, certPEM, keyPEM string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mkdir: %w", err)
	}
	base := strings.ReplaceAll(name, "/", "_")
	if err := os.WriteFile(filepath.Join(dir, base+".crt"), []byte(certPEM), 0o644); err != nil {
		return fmt.Errorf("write cert: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, base+".key"), []byte(keyPEM), 0o600); err != nil {
		return fmt.Errorf("write key: %w", err)
	}
	if reloadCmd != "" {
		cmd := exec.Command("/bin/sh", "-c", reloadCmd)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("reload %q: %v: %s", reloadCmd, err, out)
		}
	}
	return nil
}

// ── policy hits ──

func (s *Server) handlePolicyHits(w http.ResponseWriter, r *http.Request) {
	q, ok := s.Store.(interface {
		LookupPolicyHits(ctx context.Context, hours int) ([]store.PolicyHit, error)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "policy hits not configured")
		return
	}
	hits, err := q.LookupPolicyHits(r.Context(), 24)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "policy hits failed")
		return
	}
	if hits == nil {
		hits = []store.PolicyHit{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"hits": hits})
}

// ── alerts ──

type alert struct {
	ExpiresOn   string     `json:"expires_on,omitempty"`
	Attempts    int        `json:"attempts,omitempty"`
	ObservedAt  *time.Time `json:"observed_at,omitempty"`
	NASIP       string     `json:"nas_ip,omitempty"`
	Certificate string     `json:"certificate,omitempty"`
	Severity    string     `json:"severity"` // warning | critical
	Category    string     `json:"category"`
	Message     string     `json:"message"`
	// A node alert also says what it is about, so that the interface can
	// word it in its own language; Message is English.
	Code    string `json:"code,omitempty"`
	Node    string `json:"node,omitempty"`
	Site    string `json:"site,omitempty"`
	Kind    string `json:"kind,omitempty"`
	Acked   int64  `json:"acked,omitempty"`
	Next    int64  `json:"next,omitempty"`
	Lost    int64  `json:"lost,omitempty"`
	Minutes int    `json:"minutes,omitempty"`
	Pct     int    `json:"pct,omitempty"`
	// A node alert about one identity source: which, and how it failed.
	Source   string `json:"source,omitempty"`
	Failures int    `json:"failures,omitempty"`
	// A key alert is about a device: which, and how its key stands.
	Device string `json:"device,omitempty"`
}

// handleAlerts derives the alert feed live: certificate expiry, NAS
// failure ratios, and the state of the sites' nodes. No persistence —
// alerts are a view over current state.
func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	var alerts []alert
	partial := false
	if c := s.certStore(); c != nil {
		if certs, err := c.ListCerts(r.Context()); err == nil {
			for _, cert := range certs {
				switch certStatus(cert.NotAfter) {
				case "Expired":
					alerts = append(alerts, alert{Severity: "critical", Category: "certificate", Certificate: cert.Name, ExpiresOn: cert.NotAfter.Format("2006-01-02"),
						Message: cert.Name + " expired " + cert.NotAfter.Format("2006-01-02")})
				case "Expiring":
					alerts = append(alerts, alert{Severity: "warning", Category: "certificate", Certificate: cert.Name, ExpiresOn: cert.NotAfter.Format("2006-01-02"),
						Message: cert.Name + " expires " + cert.NotAfter.Format("2006-01-02")})
				}
			}
		} else {
			partial = true
		}
	}
	if q, ok := s.Store.(interface {
		LookupNasFailRates(ctx context.Context) ([]store.NasFailRate, error)
	}); ok {
		if rates, err := q.LookupNasFailRates(r.Context()); err == nil {
			for _, n := range rates {
				if n.Rate >= 0.5 {
					sev := "warning"
					if n.Rate >= 0.8 {
						sev = "critical"
					}
					alerts = append(alerts, alert{Severity: sev, Category: "device", NASIP: n.NASIP, ObservedAt: &n.ObservedAt,
						Attempts: n.Total, Pct: int(n.Rate*100 + 0.5),
						Message: fmt.Sprintf("%s: %.0f%% auth failures (24h, %d attempts)", n.NASIP, n.Rate*100, n.Total)})
				}
			}
		} else {
			partial = true
		}
	}
	// A site's nodes: one that stopped reporting, one that cannot forward
	// its events, a disk that is filling up.
	if d := s.dist(); d != nil {
		if nodes, err := d.ListNodes(r.Context()); err == nil {
			alerts = append(alerts, nodeAlertsOf(nodes, time.Now())...)
			for _, node := range nodes {
				if node.Disabled || !slices.Contains(node.Services, "radius") {
					continue
				}
				ca, blob, _, err := s.radiusCertificateCA(r.Context())
				if err == nil {
					_, err = s.caSigningKey(ca, blob)
				}
				if err != nil {
					alerts = append(alerts, alert{Severity: "warning", Category: "certificate",
						Code: "radius.eap_ca", Message: "RADIUS 802.1X: " + err.Error()})
				}
				break
			}
		} else {
			partial = true
		}
	}
	// Devices whose key needs looking after, once the compliance module
	// is on.
	if s.rotator != nil {
		if rep, err := s.rotator.Report(r.Context()); err != nil {
			partial = true
		} else if rep.Policy.Enabled {
			for _, stand := range rep.Devices {
				if stand.Attention {
					alerts = append(alerts, keyAlertOf(stand))
				}
			}
		}
	}
	if alerts == nil {
		alerts = []alert{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts, "partial": partial})
}

// ── nodes ──

// Version is the platform release, reported by /v1/nodes.
var Version = "dev"

// ── scheduled backup ──

// backupSettings is the "backup" settings section shape.
type backupSettings struct {
	Enabled bool `json:"enabled"`
	Hour    int  `json:"hour"` // 0..23 local time
	Keep    int  `json:"keep"` // files to retain, 1..365
}

func parseBackupSettings(data []byte) (backupSettings, error) {
	var v struct {
		Enabled *bool `json:"enabled"`
		Hour    *int  `json:"hour"`
		Keep    *int  `json:"keep"`
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&v) != nil || v.Enabled == nil || v.Hour == nil || *v.Hour < 0 || *v.Hour > 23 || v.Keep == nil || *v.Keep < 1 || *v.Keep > 365 {
		return backupSettings{}, errors.New("backup requires enabled, hour (0–23) and keep (1–365)")
	}
	return backupSettings{Enabled: *v.Enabled, Hour: *v.Hour, Keep: *v.Keep}, nil
}

// Include only our dated documents. Operator-created files must never be pruned.
func scheduledFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, entry := range entries {
		name := entry.Name()
		ext := filepath.Ext(name)
		if !entry.Type().IsRegular() || (ext != ".hcb" && ext != ".json") {
			continue
		}
		if _, err := time.Parse("halocta-scheduled-20060102", strings.TrimSuffix(name, ext)); err == nil {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	return paths, nil
}

type backupProtector interface {
	ProtectBackupFile(context.Context, []byte) ([]byte, error)
}

// StartBackupScheduler is called once before serving HTTP requests.
func (s *Server) StartBackupScheduler(ctx context.Context, dir string) {
	protector, ok := s.Store.(backupProtector)
	if !ok || dir == "" || s.settingStore() == nil {
		s.Log.Error("scheduled backup storage unavailable")
		return
	}
	s.backupDir = dir
	go func() {
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		lastRun := ""
		for {
			now := time.Now()
			if day := now.Format("20060102"); day != lastRun {
				done, err := s.scheduledBackup(ctx, protector, now)
				if err != nil {
					s.Log.Error("scheduled backup", "err", err)
				}
				if done {
					lastRun = day
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

func (s *Server) scheduledBackup(ctx context.Context, protector backupProtector, now time.Time) (bool, error) {
	raw, err := s.settingStore().GetSetting(ctx, "backup")
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	bs, err := parseBackupSettings(raw)
	if err != nil || !bs.Enabled || now.Hour() != bs.Hour {
		return false, err
	}
	if err := os.MkdirAll(s.backupDir, 0750); err != nil {
		return false, err
	}
	files, err := scheduledFiles(s.backupDir)
	if err != nil {
		return false, err
	}
	base := filepath.Join(s.backupDir, "halocta-scheduled-"+now.Format("20060102"))
	if !slices.Contains(files, base+".json") && !slices.Contains(files, base+".hcb") {
		doc, err := s.exportDocument(ctx)
		if err != nil {
			return false, err
		}
		blob, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			return false, err
		}
		blob, err = protector.ProtectBackupFile(ctx, blob)
		if err != nil {
			return false, err
		}
		suffix := ".json"
		if bytes.HasPrefix(blob, []byte("HCB1")) {
			suffix = ".hcb"
		}
		if err := writeBackupFile(base+suffix, blob); err != nil {
			return false, err
		}
		s.Log.Info("backup written", "file", base+suffix)
		files = append(files, base+suffix)
		sort.Strings(files)
	}
	for len(files) > bs.Keep {
		if err := os.Remove(files[0]); err != nil {
			return false, err
		}
		files = files[1:]
	}
	return true, nil
}

// Publish a complete mode-0600 file even when an earlier run was interrupted.
func writeBackupFile(name string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(name), ".backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), name)
}

// ── external administrator authentication ──

// adminAuthSettings is the "admin" settings section: directory users may
// log into the management plane when their (platform) groups map to an
// admin role. ISE calls this Admin Access.
type adminAuthSettings struct {
	Enabled bool `json:"enabled"`
	// GroupRoles maps platform groups (identity sources' group_map) to
	// admin roles; a user needs one mapped group to get in.
	GroupRoles map[string]string `json:"group_roles"`
	// UserRoles grants admin roles to specific directory usernames
	// directly — the per-user picker. Explicit assignment wins over
	// group mapping.
	UserRoles map[string]string `json:"user_roles,omitempty"`
	// DefaultRole grants access to any authenticated directory user
	// without a mapped group. Empty denies.
	DefaultRole string `json:"default_role"`
}

// roleFor uses the default only when the directory user has no matching assignment.
func (cfg adminAuthSettings) roleFor(username string, groups []string) (role, via string) {
	if assigned, ok := cfg.UserRoles[username]; ok {
		if !validRole(assigned) {
			return "", "user"
		}
		return assigned, "user"
	}
	for _, group := range groups {
		mapped, ok := cfg.GroupRoles[group]
		if !ok {
			continue
		}
		if !validRole(mapped) {
			return "", group
		}
		if roleRank(mapped) > roleRank(role) {
			role, via = mapped, group
		}
	}
	if role == "" {
		return cfg.DefaultRole, ""
	}
	return role, via
}

// externalAdminLogin authenticates a directory user against the identity
// chain and resolves the admin role from the group mapping. On success
// the account projection is upserted so RBAC lookups find the role.
func (s *Server) externalAdminLogin(r *http.Request, username, password string) (string, error) {
	st := s.settingStore()
	if st == nil {
		return "", errors.New("external admin authentication not configured")
	}
	raw, err := st.GetSetting(r.Context(), "admin")
	if err != nil {
		return "", errors.New("external admin authentication disabled")
	}
	var cfg adminAuthSettings
	if json.Unmarshal(raw, &cfg) != nil || !cfg.Enabled {
		return "", errors.New("external admin authentication disabled")
	}
	// Authenticate via the same chain as the network path.
	storeCfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		return "", errors.New("config load failed")
	}
	res, ok := snapshot.NewDirectory(storeCfg).VerifyPassword(r.Context(), username, password)
	// Network-only accounts cannot become management identities via a
	// directory group or the directory's fallback role.
	if !ok || res.Local || res.Source == "local" {
		return "", errors.New("invalid credentials")
	}
	// Precedence: explicit per-user assignment > strongest mapped
	// group > default role.
	role, via := cfg.roleFor(username, res.Groups)
	if role == "" {
		return "", fmt.Errorf("user %q authenticated but no admin role mapped", username)
	}
	if !validRole(role) {
		return "", fmt.Errorf("mapped role %q is not a valid role", role)
	}
	if err := s.ensureExternal(r.Context(), username, role); err != nil {
		s.Log.Error("external admin projection failed", "username", username, "err", err)
		return "", fmt.Errorf("admin projection failed: %w", err)
	}
	s.audit(r, "admin.external_login", map[string]any{"username": username, "role": role, "via": via})
	return role, nil
}

// roleRank orders roles for the strongest-mapping rule.
func roleRank(role string) int {
	switch role {
	case "super_admin":
		return 4
	case "policy_admin":
		return 3
	case "operator":
		return 2
	case "auditor":
		return 1
	}
	return 0
}

func validRole(role string) bool { return roleRank(role) > 0 }

func (s *Server) ensureExternal(ctx context.Context, username, role string) error {
	e, ok := s.Store.(interface {
		EnsureExternalAdmin(ctx context.Context, username, role string) error
	})
	if !ok {
		return errors.New("external admin store not configured")
	}
	return e.EnsureExternalAdmin(ctx, username, role)
}

// handleAdminProbe answers "what would this user get if they logged into
// the management plane right now?" without creating a session or a
// projection row — the test box in the admin access panel.
//
//	POST /v1/admin-access/probe {username, password}
func (s *Server) handleAdminProbe(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Username == "" || req.Password == "" {
		writeErr(w, http.StatusBadRequest, "username and password required")
		return
	}
	res := func(authed bool, source, role string, groups []string, reason string) {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated": authed, "source": source, "role": role,
			"groups": groups, "reason": reason,
		})
	}
	// Local account: the hash decides, same as the real login.
	if acct, err := s.Store.LookupAdmin(r.Context(), req.Username); err == nil && acct.Source != "external" {
		if identity.Verify(acct.Hash, req.Password) {
			res(true, "local", acct.Role, nil, "local account")
		} else {
			res(false, "local", "", nil, "invalid credentials")
		}
		return
	}
	// Directory path: authenticate, then apply the group→role mapping.
	st := s.settingStore()
	if st == nil {
		res(false, "directory", "", nil, "external admin authentication not configured")
		return
	}
	raw, err := st.GetSetting(r.Context(), "admin")
	var cfg adminAuthSettings
	if err != nil || json.Unmarshal(raw, &cfg) != nil || !cfg.Enabled {
		res(false, "directory", "", nil, "external admin authentication disabled")
		return
	}
	storeCfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		res(false, "directory", "", nil, "config load failed")
		return
	}
	dirRes, ok := snapshot.NewDirectory(storeCfg).VerifyPassword(r.Context(), req.Username, req.Password)
	if !ok || dirRes.Local || dirRes.Source == "local" {
		res(false, "directory", "", nil, "invalid credentials")
		return
	}
	role, via := cfg.roleFor(req.Username, dirRes.Groups)
	if role == "" {
		res(true, "directory", "", dirRes.Groups,
			fmt.Sprintf("authenticated, groups %v, but no admin role mapped", dirRes.Groups))
		return
	}
	reason := "default role"
	if _, assigned := cfg.UserRoles[req.Username]; assigned {
		reason = "explicit assignment"
	} else if via != "" {
		reason = "group " + via
	}
	res(true, "directory", role, dirRes.Groups, reason)
}

// handleSourceSearch lists directory users matching a pattern — the admin
// UI's per-user picker.
//
//	POST /v1/identity-sources/{name}/search {"query":"ali"}
func (s *Server) handleSourceSearch(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	var src *model.IdentitySource
	for i := range cfg.IdentitySources {
		if cfg.IdentitySources[i].Name == name {
			src = &cfg.IdentitySources[i]
			break
		}
	}
	if src == nil {
		writeErr(w, http.StatusNotFound, "identity source not found")
		return
	}
	var req struct {
		Query string `json:"query"`
		Kind  string `json:"kind"`
	}
	if err := decode(r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, 400, "invalid directory search")
		return
	}
	if req.Kind == "group" {
		if src.Type != "ad" {
			writeErr(w, 400, "group search requires Active Directory")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
		defer cancel()
		groups, more, err := identity.NewLDAP(*src).SearchADGroups(ctx, req.Query)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"groups": groups, "more": more})
		return
	}
	users, err := identity.NewLDAP(*src).SearchUsers(r.Context(), req.Query, 20)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"users": []identity.UserEntry{}, "error": err.Error()})
		return
	}
	if users == nil {
		users = []identity.UserEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// handleAuthzLog serves the authorization decisions (exec grants and
// per-command permit/deny) with server-side filters:
//
//	GET /v1/authzlog?username=&nas_ip=&result=&kind=&cmd=&site=&q=&from=&limit=
func (s *Server) handleAuthzLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 100
	if v := q.Get("limit"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &limit); err != nil || n != 1 || limit < 1 || limit > 500 {
			writeErr(w, http.StatusBadRequest, "limit must be 1..500")
			return
		}
	}
	protocol := q.Get("protocol")
	if protocol == "" {
		protocol = "tacacs"
	}
	if protocol != "radius" && protocol != "tacacs" {
		writeErr(w, 400, "unknown protocol")
		return
	}
	f := store.AuthzLogFilter{Protocol: protocol, Policy: q.Get("policy"),
		Username: q.Get("username"), NASIP: q.Get("nas_ip"),
		Result: q.Get("result"), Kind: q.Get("kind"), Cmd: q.Get("cmd"),
		Site: q.Get("site"), Q: strings.ToLower(q.Get("q")), Limit: limit,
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
		timestamp, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeErr(w, 400, "to must be RFC3339")
			return
		}
		f.To = timestamp
	}
	q2, ok := s.Store.(interface {
		LookupAuthzLog(ctx context.Context, f store.AuthzLogFilter) ([]model.AuthzEvent, error)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "authorization log not configured")
		return
	}
	events, err := q2.LookupAuthzLog(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "authz log lookup failed")
		return
	}
	if events == nil {
		events = []model.AuthzEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

// keyAlertOf is a device whose key needs looking after. Message is
// English; the interface words it in its own language from Code and the
// status.
func keyAlertOf(s compliance.Status) alert {
	a := alert{Category: "device", Code: "key." + string(s.State), Node: s.Device, Device: s.Device, Severity: "warning"}
	switch s.State {
	case compliance.Stranded, compliance.Overdue:
		a.Severity = "critical"
	}
	a.Message = fmt.Sprintf("%s: key %s", s.Device, s.State)
	if s.Error != "" {
		a.Message += " (" + s.Error + ")"
	}
	return a
}
