package adminapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"

	"halocta/internal/model"
	"halocta/internal/store"
)

// Identity sources: the directories users are looked up in
// (docs/design.md section 4.2). A source is one directory — a domain —
// and may answer at several servers, one of them in each site
// (docs/design-distributed.md, section 6.4).

var (
	serverNameRE           = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
	directoryPrivateKeyPEM = regexp.MustCompile(`(?i)----+[ \t]*(?:BEGIN|END)[ \t]+[^\r\n-]*PRIVATE[ \t]+KEY\b`)
)

// Check the PEM boundary, even for a truncated or malformed key block.
// CertPool intentionally skips non-certificate blocks, but the source PEM
// is persisted verbatim and distributed to readers.
func validateDirectoryCA(value string) error {
	if directoryPrivateKeyPEM.MatchString(value) {
		return errors.New("the directory CA field accepts public certificates only. Remove the private key.")
	}
	return nil
}

// sourceView is an identity source as administrators see it: never its
// bind password, only whether one is set.
type sourceView struct {
	model.IdentitySource
	Builtin         bool `json:"builtin,omitempty"`
	Users           int  `json:"users,omitempty"`
	BindPasswordSet bool `json:"bind_password_set"`
}

func viewOfSource(src model.IdentitySource) sourceView {
	v := sourceView{IdentitySource: src.WithLegacyTransport(), BindPasswordSet: src.BindPassword != ""}
	v.BindPassword = ""
	return v
}

func (s *Server) handleSourceList(w http.ResponseWriter, r *http.Request) {
	cfg, version, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	if !certAdmin(r) {
		summaries := []map[string]any{{"name": "local", "type": "local", "builtin": true}}
		for _, src := range cfg.IdentitySources {
			summaries = append(summaries, map[string]any{"name": src.Name, "type": src.Type})
		}
		writeJSON(w, http.StatusOK, map[string]any{"identity_sources": summaries})
		return
	}
	out := make([]sourceView, 0, len(cfg.IdentitySources)+1)
	// The built-in local store is a first-class, non-deletable source.
	out = append(out, sourceView{
		IdentitySource: model.IdentitySource{Name: "local", Type: "local"},
		Builtin:        true,
		Users:          len(cfg.Users),
	})
	for _, src := range cfg.IdentitySources {
		out = append(out, viewOfSource(src))
	}
	writeJSON(w, http.StatusOK, map[string]any{"identity_sources": out, "active_sequence": cfg.ActiveIdentitySequence(), "identity_sequences": cfg.IdentitySequences, "config_version": version})
}

// validateServers checks a source's servers: each has a name of its own
// and an address, and names a site that exists — or no site, which makes
// it everyone's.
func (s *Server) validateServers(ctx context.Context, src *model.IdentitySource) error {
	if err := validateDirectoryCA(src.CACert); err != nil {
		return err
	}
	if err := src.ValidateDirectoryTransport(); err != nil {
		return err
	}
	seen := map[string]bool{}
	sites := map[string]bool{}
	if d := s.dist(); d != nil && len(src.Servers) > 0 {
		list, err := d.ListSites(ctx)
		if err != nil {
			return fmt.Errorf("sites could not be read")
		}
		for _, site := range list {
			sites[site.Name] = true
		}
	}
	for i := range src.Servers {
		srv := &src.Servers[i]
		if !serverNameRE.MatchString(srv.Name) {
			return fmt.Errorf("server %d: a name is required (letters, digits, hyphens)", i+1)
		}
		if seen[srv.Name] {
			return fmt.Errorf("server %q is named twice", srv.Name)
		}
		seen[srv.Name] = true
		if srv.Site != "" && !sites[srv.Site] {
			return fmt.Errorf("server %q names site %q, which does not exist", srv.Name, srv.Site)
		}
	}
	if src.Type == "ad" && src.BaseDN == "" {
		endpoints := src.ServersFor("")
		catalogs := 0
		for _, endpoint := range endpoints {
			u, err := url.Parse(endpoint.URL)
			if err == nil && (u.Port() == "3268" || u.Port() == "3269") {
				catalogs++
			}
		}
		if catalogs > 0 && catalogs != len(endpoints) {
			return fmt.Errorf("forest search requires Global Catalog ports on every directory server")
		}
	}
	return nil
}

// fillStoredSecrets completes a source as a save leaves it: a bind
// password left blank keeps the stored one, and so do servers left out.
func (s *Server) fillStoredSecrets(ctx context.Context, src *model.IdentitySource, expectedVersion *int64) error {
	if expectedVersion == nil && src.BindPassword != "" && src.Servers != nil {
		return nil
	}
	cfg, version, err := s.Store.LoadConfig(ctx)
	if err != nil {
		return err
	}
	if expectedVersion != nil && version != *expectedVersion {
		return store.ErrSourceOrderChanged
	}
	for _, existing := range cfg.IdentitySources {
		if existing.Name != src.Name {
			continue
		}
		if src.BindPassword == "" {
			src.BindPassword = existing.BindPassword
		}
		if src.Servers == nil {
			src.Servers = existing.Servers
		}
	}
	return nil
}

func (s *Server) handleSourceUpsert(w http.ResponseWriter, r *http.Request) {
	var src model.IdentitySource
	if err := decode(r, &src); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if src.Name == "local" || src.Type == "local" {
		writeErr(w, http.StatusBadRequest, "the built-in local source cannot be modified")
		return
	}
	if src.Name == "" || src.URL == "" {
		writeErr(w, http.StatusBadRequest, "name and url required")
		return
	}
	if err := s.fillStoredSecrets(r.Context(), &src, nil); err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	if err := s.validateServers(r.Context(), &src); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src.Type, src.UserFilter = normalizeSourceType(src.Type, src.UserFilter)
	src = src.WithLegacyTransport()
	if err := s.Store.UpsertIdentitySource(r.Context(), src); err != nil {
		mapStoreErr(w, err, "identity source")
		return
	}
	s.audit(r, "identity_source.upsert", map[string]any{"name": src.Name, "type": src.Type, "servers": len(src.Servers), "start_tls": src.StartTLS})
	s.configChanged(r)
	writeJSON(w, http.StatusCreated, viewOfSource(src))
}

func (s *Server) handleSourceUpdate(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		model.IdentitySource
		Expected map[string][]string `json:"expected_group_map"`
		Version  *int64              `json:"expected_version"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := req.IdentitySource
	src.ExpectedGroupMap = req.Expected
	if src.Name == "" {
		src.Name = name
	}
	if name == "local" || src.Type == "local" {
		writeErr(w, http.StatusBadRequest, "the built-in local source cannot be modified")
		return
	}
	if src.Name != name {
		writeErr(w, http.StatusBadRequest, "name in body and path differ")
		return
	}
	if src.URL == "" {
		writeErr(w, http.StatusBadRequest, "url required")
		return
	}
	// A blank bind password keeps the stored one, and so do servers left out.
	if err := s.fillStoredSecrets(r.Context(), &src, req.Version); err != nil {
		if errors.Is(err, store.ErrSourceOrderChanged) {
			writeErr(w, http.StatusConflict, "Configuration changed. Review the latest identity source before saving.")
			return
		}
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	if err := s.validateServers(r.Context(), &src); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src.Type, src.UserFilter = normalizeSourceType(src.Type, src.UserFilter)
	src = src.WithLegacyTransport()
	var err error
	if req.Version != nil {
		db, ok := s.Store.(interface {
			SaveIdentitySource(context.Context, model.IdentitySource, *int64) error
		})
		if !ok {
			writeErr(w, 501, "versioned identity source edits unavailable")
			return
		}
		err = db.SaveIdentitySource(r.Context(), src, req.Version)
	} else {
		err = s.Store.UpsertIdentitySource(r.Context(), src)
	}
	if err != nil {
		if errors.Is(err, store.ErrSourceOrderChanged) {
			writeErr(w, http.StatusConflict, "Configuration changed. Review the latest identity source before saving.")
			return
		}
		if errors.Is(err, store.ErrGroupMapChanged) {
			writeErr(w, 409, "AD group mappings changed. Reopen the identity source before saving.")
			return
		}
		mapStoreErr(w, err, "identity source")
		return
	}
	s.audit(r, "identity_source.upsert", map[string]any{"name": name, "servers": len(src.Servers), "start_tls": src.StartTLS})
	s.configChanged(r)
	writeJSON(w, http.StatusOK, viewOfSource(src))
}

func (s *Server) handleSourceDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == "local" {
		writeErr(w, http.StatusBadRequest, "the built-in local source cannot be deleted")
		return
	}
	if err := s.Store.DeleteIdentitySource(r.Context(), name); mapStoreErr(w, err, "identity source") {
		return
	}
	s.audit(r, "identity_source.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}
