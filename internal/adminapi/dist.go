package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"halocta/internal/maildelivery"
	"halocta/internal/model"
	"halocta/internal/policy"
	"halocta/internal/snapshot"
	"halocta/internal/store"
)

// The distributed deployment: the sites an administrator manages and the
// nodes under them, and the four endpoints a node itself uses — enroll,
// fetch the configuration, heartbeat, forward events
// (docs/design-distributed.md).

// distStore is the distributed-deployment extension of AdminStore.
type distStore interface {
	ListSites(ctx context.Context) ([]store.Site, error)
	UpsertSite(ctx context.Context, s store.Site) error
	DeleteSite(ctx context.Context, name string) error
	ManagementSite(ctx context.Context) (string, error)
	SetManagementSite(ctx context.Context, site, expected string) error

	CreateNode(ctx context.Context, n store.Node, enrollHash string, enrollExpires time.Time) error
	ListNodes(ctx context.Context) ([]store.Node, error)
	DeleteNode(ctx context.Context, id string) error
	SetNodeDisabled(ctx context.Context, id string, disabled bool) error

	NodeByEnroll(ctx context.Context, enrollHash string) (store.Node, error)
	NodeByToken(ctx context.Context, tokenHash string) (store.Node, error)
	EnrollNode(ctx context.Context, id, enrollHash, tokenHash string, services []string, version string) error
	NodeHeartbeat(ctx context.Context, id string, st store.NodeStatus) error

	IngestNodeEvents(ctx context.Context, node, site, kind string, events []store.NodeEvent) (int64, error)
	ResyncNodeEvents(ctx context.Context, node, kind string, next int64) error
}

func (s *Server) dist() distStore {
	if d, ok := s.Store.(distStore); ok {
		return d
	}
	return nil
}

func (s *Server) registerDist() {
	m := s.mux
	// Administrator: sites and the nodes under them.
	m.HandleFunc("GET /v1/sites", s.auth(s.handleSiteList))
	m.HandleFunc("POST /v1/sites", s.objectWrite(s.handleSiteUpsert))
	m.HandleFunc("DELETE /v1/sites/{name}", s.auth(s.handleSiteDelete))
	m.HandleFunc("GET /v1/nodes", s.auth(s.handleNodeList))
	m.HandleFunc("PUT /v1/nodes/management/services/{service}", s.auth(s.setHostService))
	m.HandleFunc("PUT /v1/nodes/site/{id}/services/{service}", s.auth(s.setHostService))
	m.HandleFunc("PUT /v1/nodes/management/site", s.auth(s.handleManagementSite))
	m.HandleFunc("POST /v1/node/installers/{id}", s.fetchNativePackage)
	m.HandleFunc("POST /v1/nodes/{id}/install-command", s.auth(s.handleNativePackage))
	m.HandleFunc("POST /v1/nodes/{id}/software", s.auth(s.queueSoftware))
	m.HandleFunc("GET /v1/node/software", s.nodeAuth(s.nodeSoftware))
	m.HandleFunc("POST /v1/node/software", s.nodeAuth(s.nodeSoftware))
	m.HandleFunc("GET /v1/node/software/{job}", s.nodeAuth(s.nodeSoftware))
	m.HandleFunc("POST /v1/nodes/{id}/installer", s.auth(s.handleNativePackage))
	m.HandleFunc("POST /v1/nodes", s.auth(s.handleNodeCreate))
	m.HandleFunc("DELETE /v1/nodes/{id}", s.auth(s.handleNodeDelete))
	m.HandleFunc("PUT /v1/nodes/{id}/disabled", s.auth(s.handleNodeDisabled))
	m.HandleFunc("POST /v1/nodes/{id}/resync", s.auth(s.handleNodeResync))
	// Node: enrollment, then what an enrolled node does.
	m.HandleFunc("POST /v1/node/enroll", s.handleNodeEnroll)
	m.HandleFunc("GET /v1/sites/{site}/accounting-targets", s.auth(s.accountingTargets))
	m.HandleFunc("POST /v1/sites/{site}/accounting-targets", s.auth(s.accountingTargets))
	m.HandleFunc("PUT /v1/sites/{site}/accounting-targets/{id}", s.auth(s.accountingTargets))
	m.HandleFunc("DELETE /v1/sites/{site}/accounting-targets/{id}", s.auth(s.accountingTargets))
	m.HandleFunc("GET /v1/sites/{site}/portal-apps", s.auth(s.handlePortalApps))
	m.HandleFunc("PUT /v1/sites/{site}/portal-apps/{provider}", s.auth(s.handlePortalApps))
	s.registerPortalGrants(m)
	m.HandleFunc("POST /v1/node/guest-sessions", s.nodeAuth(s.nodeGuestSessions))
	m.HandleFunc("GET /v1/sessions/guests", s.auth(s.listGuestSessions))
	m.HandleFunc("GET /v1/sites/{site}/portal-passes", s.auth(s.handlePortalPasses))
	m.HandleFunc("POST /v1/sites/{site}/portal-passes", s.auth(s.handlePortalPasses))
	m.HandleFunc("POST /v1/sites/{site}/portal-passes/revoke", s.auth(s.handlePortalPasses))
	m.HandleFunc("GET /v1/sites/{site}/dhcp", s.auth(s.siteDHCP))
	m.HandleFunc("PUT /v1/sites/{site}/dhcp", s.auth(s.siteDHCP))
	m.HandleFunc("GET /v1/sites/{site}/dhcp/leases", s.auth(s.siteDHCPLeases))
	m.HandleFunc("GET /v1/sites/{site}/dhcp/observations", s.auth(s.dhcpObservations))
	m.HandleFunc("GET /v1/node/dhcp", s.nodeAuth(s.nodeDHCP))
	m.HandleFunc("GET /v1/node/config", s.nodeAuth(s.handleNodeConfig))
	m.HandleFunc("GET /v1/nodes/{id}/ad-members", s.auth(s.handleADMembers))
	m.HandleFunc("POST /v1/nodes/{id}/ad-members/{member}/join", s.auth(s.handleADMembers))
	m.HandleFunc("POST /v1/node/ad-members", s.nodeAuth(s.handleNodeADMember))
	m.HandleFunc("POST /v1/node/heartbeat", s.nodeAuth(s.handleNodeHeartbeat))
	m.HandleFunc("POST /v1/node/wireless-lease", s.nodeAuth(func(w http.ResponseWriter, r *http.Request) {
		if !slices.Contains(nodeOf(r).Services, "radius") {
			writeErr(w, 403, "RADIUS service required")
			return
		}
		var req model.WirelessLeaseRequest
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := decode(r, &req); err != nil {
			writeErr(w, 400, "invalid lease")
			return
		}
		db, ok := s.Store.(interface {
			WirelessLease(context.Context, model.WirelessLeaseRequest) (model.WirelessLeaseResult, error)
		})
		if !ok {
			writeErr(w, 503, "quota store unavailable")
			return
		}
		result, err := db.WirelessLease(r.Context(), req)
		if err != nil {
			writeErr(w, 503, "wireless lease unavailable")
			return
		}
		writeJSON(w, 200, result)
	}))
	m.HandleFunc("POST /v1/node/certificate", s.nodeAuth(s.handleNodeCertificate))
	m.HandleFunc("POST /v1/node/commands/next", s.nodeAuth(s.handleNodeCommandNext))
	m.HandleFunc("POST /v1/node/commands/{id}/result", s.nodeAuth(s.handleNodeCommandResult))
	m.HandleFunc("POST /v1/node/events", s.nodeAuth(s.handleNodeEvents))
}

// distNameRE matches a site or node id: what a path segment and a file
// name take without escaping.
var distNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// enrollTTL is how long an enrollment token waits to be used.
const enrollTTL = 24 * time.Hour

// nodeSilence is how long a node may go without reporting before it counts
// as offline (it reports every 30 seconds).
const nodeSilence = 2 * time.Minute

// newToken makes a bearer token and its hash: the token is shown to the
// caller once, the hash is what is stored and looked up.
func newToken() (token, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	return token, tokenHash(token), nil
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

const nodeKey ctxKey = 3

// nodeAuth admits a request carrying an enrolled, unrevoked node token.
// A revoked node and an unknown token get the same answer: the caller
// does not learn which.
func (s *Server) nodeAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			writeErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		d := s.dist()
		if d == nil {
			writeErr(w, http.StatusNotImplemented, "node management not configured")
			return
		}
		n, err := d.NodeByToken(r.Context(), tokenHash(token))
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusUnauthorized, "invalid node token")
			return
		case err != nil:
			writeErr(w, http.StatusInternalServerError, "node lookup failed")
			return
		}
		ctx := context.WithValue(r.Context(), nodeKey, n)
		// What a node does is audited under its own name.
		ctx = context.WithValue(ctx, userKey, "node:"+n.ID)
		next(w, r.WithContext(ctx))
	}
}

func nodeOf(r *http.Request) store.Node {
	n, _ := r.Context().Value(nodeKey).(store.Node)
	return n
}

// ── administrator: sites ──

func (s *Server) handleSiteList(w http.ResponseWriter, r *http.Request) {
	d := s.dist()
	if d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	}
	sites, err := listSiteViews(r.Context(), d)
	if err != nil {
		writeErr(w, 500, "site inventory unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": sites})
}

// siteView is a site as administrators see it, and how many nodes are
// under it.
type siteView struct {
	store.Site
	Nodes int `json:"nodes"`
}

func listSiteViews(ctx context.Context, d distStore) ([]siteView, error) {
	sites, err := d.ListSites(ctx)
	if err != nil {
		return nil, err
	}
	nodes, err := d.ListNodes(ctx)
	if err != nil {
		return nil, err
	}
	managementSite, err := d.ManagementSite(ctx)
	if err != nil {
		return nil, err
	}
	var agentID string
	if h, ok := d.(hostServiceStore); ok {
		host, err := h.ManagementHost(ctx)
		if err != nil {
			return nil, err
		}
		agentID = host.AgentNode
	}
	counts := make(map[string]int)
	if managementSite != "" {
		counts[managementSite]++
	}
	for _, n := range nodes {
		if n.ID != agentID {
			counts[n.Site]++
		}
	}
	views := make([]siteView, len(sites))
	for i, site := range sites {
		// Never echo runtime-only credentials from older or imported site JSON.
		settings, err := settingsMap(site.Settings)
		if err != nil {
			return nil, err
		}
		for key := range settings {
			if strings.EqualFold(key, "portal_passes") || strings.EqualFold(key, "portal_apps") {
				delete(settings, key)
			}
		}
		site.Settings, err = json.Marshal(settings)
		if err != nil {
			return nil, err
		}
		views[i] = siteView{Site: site, Nodes: counts[site.Name] + site.DedicatedNodes}
	}
	return views, nil
}

func (s *Server) handleSiteUpsert(w http.ResponseWriter, r *http.Request) {
	d := s.dist()
	if d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	}
	var req struct {
		Name        string          `json:"name"`
		Description *string         `json:"description"` // absent: the one it has stays
		Settings    json.RawMessage `json:"settings"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !distNameRE.MatchString(req.Name) {
		writeErr(w, http.StatusBadRequest, "site name must be 1-63 letters, digits or hyphens, starting with a letter or digit")
		return
	}
	// A site's source chain names the sources that exist.
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config load failed")
		return
	}
	site, err := siteAfterSave(r.Context(), d, req.Name, req.Description, req.Settings, &cfg)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := d.UpsertSite(r.Context(), site); err != nil {
		mapStoreErr(w, err, "site")
		return
	}
	s.audit(r, "site.upsert", map[string]any{"name": site.Name})
	s.configChanged(r)
	// What was stored is what answers: an administrator is never told of
	// a change that did not happen.
	stored, err := listSiteViews(r.Context(), d)
	if err != nil {
		writeErr(w, 500, "site inventory unavailable")
		return
	}
	for _, v := range stored {
		if v.Name == site.Name {
			writeJSON(w, http.StatusCreated, v)
			return
		}
	}
	writeErr(w, http.StatusNotFound, "site not found")
}

// ── a site's settings ──

// A site's settings are one JSON object (docs/design-distributed.md
// sections 5 and 6). They reach the site's nodes with their snapshot.
// There is no secret among them: keys are each device's own
// (docs/design.md, section 3.3).

// siteSettingChecks validates the value of each setting a site may have,
// as an administrator sends it, against the configuration it refers to.
var siteSettingChecks = map[string]func(v json.RawMessage, cfg *model.Config) error{
	"radius_machine": func(v json.RawMessage, cfg *model.Config) error {
		if string(v) == "null" {
			return nil
		}
		var m model.RadiusMachineTrust
		if err := json.Unmarshal(v, &m); err != nil {
			return err
		}
		if !slices.ContainsFunc(cfg.IdentitySources, func(s model.IdentitySource) bool { return s.Type == "ad" && s.Name == m.Source }) {
			return errors.New("select a configured AD source")
		}
		return m.Validate()
	},
	"radius_ttls_pap": func(v json.RawMessage, _ *model.Config) error {
		var enabled bool
		return json.Unmarshal(v, &enabled)
	},
	"radius_domains": func(v json.RawMessage, cfg *model.Config) error {
		var routes []model.RadiusDomain
		if err := json.Unmarshal(v, &routes); err != nil {
			return err
		}
		return model.ValidateRadiusDomains(routes)
	},
	"identity": func(v json.RawMessage, cfg *model.Config) error {
		var id model.SiteIdentity
		if err := json.Unmarshal(v, &id); err != nil {
			return errors.New("identity must be an object with a chain of source names")
		}
		if id.BudgetMS < 0 || id.BudgetMS > maxBudgetMS {
			return fmt.Errorf("identity.budget_ms must be 0 (the default) or at most %d", maxBudgetMS)
		}
		sources := map[string]bool{"local": true}
		for _, src := range cfg.IdentitySources {
			sources[src.Name] = true
		}
		seen := map[string]bool{}
		for _, name := range id.Chain {
			if name == "" {
				return errors.New("identity.chain must name identity sources")
			}
			if seen[name] {
				return fmt.Errorf("identity.chain names %q twice", name)
			}
			seen[name] = true
			if !sources[name] {
				return fmt.Errorf("identity.chain names %q, which is not an identity source", name)
			}
		}
		return nil
	},
}

// maxBudgetMS is the longest a site may let its whole source chain take:
// beyond it the device has long given up.
const maxBudgetMS = 30000

// settingsMap reads a site's settings; none is an empty object.
func settingsMap(raw json.RawMessage) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "{}" {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("settings must be a JSON object")
	}
	return out, nil
}

// siteAfterSave is the site as a save leaves it. A description that is
// sent replaces the one it had. Settings are applied on top of the ones it
// has: every setting sent replaces the one before it, and one sent as null
// is removed.
func siteAfterSave(ctx context.Context, d distStore, name string, description *string, incoming json.RawMessage, cfg *model.Config) (store.Site, error) {
	site := store.Site{Name: name}
	sites, err := d.ListSites(ctx)
	if err != nil {
		return site, fmt.Errorf("site settings could not be read")
	}
	for _, s := range sites {
		if s.Name == name {
			site = s
			break
		}
	}
	if description != nil {
		site.Description = *description
	}
	if site.Settings, err = mergeSettings(site.Settings, incoming, cfg); err != nil {
		return site, err
	}
	return site, nil
}

// mergeSettings applies what an administrator saves to a site's settings.
// A setting this build no longer has — the site key there once was — is
// dropped, whatever the administrator sends.
func mergeSettings(current, incoming json.RawMessage, cfg *model.Config) (json.RawMessage, error) {
	merged, err := settingsMap(current)
	if err != nil {
		return nil, err
	}
	for k := range merged {
		if _, known := siteSettingChecks[k]; !known {
			delete(merged, k)
		}
	}
	given, err := settingsMap(incoming)
	if err != nil {
		return nil, err
	}
	for k, v := range given {
		check, known := siteSettingChecks[k]
		if !known {
			return nil, fmt.Errorf("unknown site setting %q", k)
		}
		if err := check(v, cfg); err != nil {
			return nil, err
		}
		if string(v) == "null" {
			delete(merged, k)
			continue
		}
		merged[k] = v
	}
	out, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	var settings model.SiteSettings
	if err = json.Unmarshal(out, &settings); err != nil {
		return nil, err
	}
	if m := settings.RadiusMachine; m != nil && settings.Identity != nil && len(settings.Identity.Chain) > 0 && !slices.Contains(settings.Identity.Chain, m.Source) {
		return nil, errors.New("add the machine AD directory to the site identity chain")
	}
	for _, r := range settings.RadiusDomains {
		found := false
		for _, src := range cfg.IdentitySources {
			if src.Type == "ad" && src.Name == r.Source {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("RADIUS domain %q needs a configured AD source", r.Realm)
		}
		if settings.Identity != nil && len(settings.Identity.Chain) > 0 && !slices.Contains(settings.Identity.Chain, r.Source) {
			return nil, fmt.Errorf("add AD source %q to the site's identity chain", r.Source)
		}
	}
	return out, nil
}

// nodeSnapshot is what a node fetches: the configuration, with the node's
// own name and site and the site's settings — secrets included, since the
// node is authenticated and its devices need the key.
type nodeSnapshot struct {
	EndpointPolicies []model.Policy        `json:"endpoint_policies,omitempty"`
	PortalFlows      model.NodePortalFlows `json:"portal_flows,omitempty"`
	Version          int64                 `json:"version"`
	Changed          bool                  `json:"changed,omitempty"`
	Site             string                `json:"site"`
	Node             string                `json:"node,omitempty"`
	Settings         *model.SiteSettings   `json:"settings"`
	Config           model.Config          `json:"config"`
}

// configForSite is the configuration as a node of that site gets it
// (docs/design-distributed.md, sections 5.1 and 6.4): with the site's
// settings; with the site's chain of sources when it has one, and only
// those; each source reached as this site reaches it; and never another
// site's credentials.
func configForSite(cfg model.Config, site string, settings json.RawMessage) model.Config {
	cfg.Users = slices.Clone(cfg.Users)
	for i := range cfg.Users {
		cfg.Users[i].Email = ""
	}
	cfg.DirectoryUsers = slices.Clone(cfg.DirectoryUsers)
	for i := range cfg.DirectoryUsers {
		cfg.DirectoryUsers[i].Email = ""
		cfg.DirectoryUsers[i].EmailManual = false
	}
	st := model.SiteSettings{}
	_ = json.Unmarshal(settings, &st)
	st.AccountingTargets = nil
	st.PortalApps = nil // only the authenticated node snapshot may add application credentials
	st.PortalPasses = nil
	cfg.Site = &st
	inChain := map[string]bool{}
	if st.Identity != nil && len(st.Identity.Chain) > 0 {
		for _, name := range st.Identity.Chain {
			inChain[name] = true
		}
		// The site's chain is the one that applies; the sequence every
		// node shares would only be in the way.
		cfg.IdentitySequences, cfg.IdentityDefault = nil, ""
	}
	var kept []model.IdentitySource
	for _, src := range cfg.IdentitySources {
		if len(inChain) > 0 && !inChain[src.Name] {
			continue
		}
		// As this site reaches it: its own servers first (section 6.4).
		servers := src.ServersFor(site)
		if len(servers) > 0 {
			src.URL = servers[0].URL
		}
		src.Servers = servers
		kept = append(kept, src.WithLegacyTransport())
	}
	cfg.IdentitySources = kept
	if len(inChain) > 0 {
		factors := append([]model.ManagedFactor(nil), cfg.ManagedFactors...)
		for i := range factors {
			if !inChain[factors[i].Source] {
				factors[i].Secret = ""
			}
		}
		cfg.ManagedFactors = factors
	}
	return policy.SitePlatformScopes(policy.RuntimeADGroups(cfg))
}

// siteSettingsOf are the settings of the site a node belongs to.
func siteSettingsOf(sites []store.Site, site string) json.RawMessage {
	for _, s := range sites {
		if s.Name == site {
			return s.Settings
		}
	}
	return json.RawMessage("{}")
}

func (s *Server) handleSiteDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if d := s.dist(); d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	} else if err := d.DeleteSite(r.Context(), name); mapStoreErr(w, err, "site") {
		return
	}
	// Its nodes go with it, and with them their access to the configuration.
	s.audit(r, "site.delete", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

// ── administrator: nodes ──

type nodeView struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Site            string          `json:"site"`
	Services        []string        `json:"services"`
	ServiceRevision int64           `json:"service_revision,omitempty"`
	Version         string          `json:"version"`
	Enrolled        bool            `json:"enrolled"`
	Pending         bool            `json:"pending"`
	Disabled        bool            `json:"disabled"`
	ConfigVersion   int64           `json:"config_version"`
	LastSeen        *time.Time      `json:"last_seen,omitempty"`
	Status          json.RawMessage `json:"status,omitempty"`
}

func nodeViewOf(n store.Node) nodeView {
	v := nodeView{
		ID: n.ID, Name: n.Name, Site: n.Site, Services: n.Services, ServiceRevision: n.ServiceRevision, Version: n.Version,
		Enrolled: n.Enrolled, Pending: n.Pending, Disabled: n.Disabled,
		ConfigVersion: n.ConfigVersion, LastSeen: n.LastSeen,
	}
	if len(n.Status) > 0 && string(n.Status) != "{}" {
		v.Status = n.Status
	}
	if v.Services == nil {
		v.Services = []string{}
	}
	return v
}

func (s *Server) handleNodeList(w http.ResponseWriter, r *http.Request) {
	d := s.dist()
	if d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	}
	nodes, err := d.ListNodes(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "node list failed")
		return
	}
	out := make([]nodeView, len(nodes))
	for i := range nodes {
		out[i] = nodeViewOf(nodes[i])
	}
	// The management node itself heads the list page, so its health is
	// seen next to the nodes it serves.
	site, err := d.ManagementSite(r.Context())
	if err != nil {
		writeErr(w, 500, "management site unavailable")
		return
	}
	self := map[string]any{"site": site, "version": Version, "native_installer": s.NativeRelease.Runtime != "" && s.NativeRelease.CA != "" && s.NativeRelease.Management != ""}
	if db, ok := s.Store.(softwareStore); ok && s.SoftwareDigest != "" {
		if updates, err := db.SoftwareUpdates(r.Context()); err == nil {
			self["native_release"] = s.SoftwareDigest
			self["software_updates"] = updates
		}
	}
	if host, err := os.Hostname(); err == nil && host != "" {
		self["name"] = host
	}
	if v, err := s.Store.ConfigVersion(r.Context()); err == nil {
		self["config_version"] = v
	}
	result := map[string]any{"nodes": out, "management": self}
	if h, ok := s.Store.(hostServiceStore); ok {
		host, err := h.ManagementHost(r.Context())
		if err != nil {
			writeErr(w, 500, "host services unavailable")
			return
		}
		self["host"] = host
		if host.Hostname != "" {
			self["name"] = host.Hostname
		}
	}
	if db, ok := s.Store.(ssoNodeStore); ok {
		roles, err := db.SSORoles(r.Context())
		if err != nil {
			writeErr(w, 500, "service inventory unavailable")
			return
		}
		for i := range roles {
			roles[i].DBRole = ""
		}
		result["service_roles"] = roles
	}
	writeJSON(w, http.StatusOK, result)
}

func (s *Server) handleManagementSite(w http.ResponseWriter, r *http.Request) {
	d := s.dist()
	if d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	}
	var req struct {
		Site     *string `json:"site"`
		Expected *string `json:"expected_site"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := decode(r, &req); err != nil || req.Site == nil || req.Expected == nil {
		writeErr(w, 400, "site and expected_site are required")
		return
	}
	if (*req.Site != "" && !distNameRE.MatchString(*req.Site)) || (*req.Expected != "" && !distNameRE.MatchString(*req.Expected)) {
		writeErr(w, 400, "invalid site name")
		return
	}
	err := d.SetManagementSite(r.Context(), *req.Site, *req.Expected)
	switch {
	case errors.Is(err, store.ErrHostPlacement), errors.Is(err, store.ErrSSOPlacementInUse):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrManagementSiteChanged):
		writeErr(w, http.StatusConflict, "management site changed")
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "site not found")
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "management site update failed")
	default:
		s.audit(r, "node.management.site", map[string]any{"target": "management", "site": *req.Site})
		writeJSON(w, http.StatusOK, map[string]string{"site": *req.Site})
	}
}

// handleNodeCreate registers a node and hands out its enrollment token
// — the only time it is shown.
func (s *Server) handleNodeCreate(w http.ResponseWriter, r *http.Request) {
	d := s.dist()
	if d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	}
	var req struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Site     string   `json:"site"`
		Services []string `json:"services"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !distNameRE.MatchString(req.ID) {
		writeErr(w, http.StatusBadRequest, "node id must be 1-63 letters, digits or hyphens, starting with a letter or digit")
		return
	}
	if req.Site == "" {
		writeErr(w, http.StatusBadRequest, "site is required")
		return
	}
	services := []string{}
	for _, svc := range req.Services {
		if svc == "tacacs" || svc == "radius" || svc == "sso" {
			services = append(services, svc)
		}
	}
	token, hash, err := newToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	expires := time.Now().Add(enrollTTL)
	err = d.CreateNode(r.Context(), store.Node{ID: req.ID, Name: req.Name, Site: req.Site, Services: services}, hash, expires)
	if err != nil {
		if trialError(w, err) {
			return
		}
		if errors.Is(err, store.ErrSSOGlobalOnly) {
			mapStoreErr(w, err, "SSO node")
			return
		}
		// Most often a node that already exists: the primary key refuses.
		writeErr(w, http.StatusBadRequest, "node not created (does the id already exist, or the site not?)")
		return
	}
	s.audit(r, "node.create", map[string]any{"id": req.ID, "site": req.Site, "services": services})
	writeJSON(w, http.StatusCreated, map[string]any{
		"node_id": req.ID, "site": req.Site,
		"enroll_token": token, "enroll_expires": expires,
	})
}

func (s *Server) handleNodeDelete(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if d := s.dist(); d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	} else if err := d.DeleteNode(r.Context(), id); mapStoreErr(w, err, "node") {
		return
	}
	s.audit(r, "node.delete", map[string]any{"id": id})
	w.WriteHeader(http.StatusNoContent)
}

// handleNodeDisabled revives or revokes a node's access without deleting
// its record, so its history stays.
func (s *Server) handleNodeDisabled(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		Disabled bool `json:"disabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if d := s.dist(); d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	} else if err := d.SetNodeDisabled(r.Context(), id, req.Disabled); mapStoreErr(w, err, "node") {
		return
	}
	action := "node.enable"
	if req.Disabled {
		action = "node.revoke"
	}
	s.audit(r, action, map[string]any{"id": id})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "disabled": req.Disabled})
}

// handleNodeResync accepts that a node's events with sequence numbers
// below `next` are missing, so it can go on forwarding. Only for a node
// that reported a gap it cannot close; the skip is audited.
func (s *Server) handleNodeResync(w http.ResponseWriter, r *http.Request) {
	id, kind := r.PathValue("id"), r.URL.Query().Get("kind")
	var req struct {
		Next int64 `json:"next"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	known := false
	for _, k := range store.NodeKinds {
		known = known || k == kind
	}
	if !known || req.Next < 1 {
		writeErr(w, http.StatusBadRequest, "kind must be one of "+strings.Join(store.NodeKinds, ", ")+" and next at least 1")
		return
	}
	if d := s.dist(); d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	} else if err := d.ResyncNodeEvents(r.Context(), id, kind, req.Next); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "node not found")
		} else {
			writeErr(w, http.StatusInternalServerError, "resync failed")
		}
		return
	}
	s.audit(r, "node.resync", map[string]any{"id": id, "kind": kind, "next": req.Next})
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "kind": kind, "next": req.Next})
}

// nodeAlertsOf names what keeps a site's nodes from doing their job: a node
// that stopped reporting, one that cannot forward its events, and a disk
// that is filling up — the queue lives on it. The disk thresholds are the
// design's (section 7.3): 70, 85 and 95 percent. A node that was never
// enrolled, or is revoked, is not expected to report.
func nodeAlertsOf(nodes []store.Node, now time.Time) []alert {
	var out []alert
	for _, n := range nodes {
		if !n.Enrolled || n.Disabled {
			continue
		}
		var st struct {
			DiskUsed int `json:"disk_used_pct"`
			Details  struct {
				Gaps              map[string]struct{ Acked, Next float64 } `json:"gaps"`
				RadiusCertificate string                                   `json:"radius_certificate"`
			} `json:"details"`
			ServiceStatus map[string]store.ServiceStatus `json:"service_status"`
		}
		_ = json.Unmarshal(n.Status, &st)
		who := n.Name
		if who == "" {
			who = n.ID
		}
		if st.DiskUsed >= 70 {
			a := alert{Severity: "warning", Category: "node", Code: "node.disk",
				Node: n.ID, Site: n.Site, Pct: st.DiskUsed}
			a.Message = fmt.Sprintf("%s (%s): disk %d%% used", who, n.Site, st.DiskUsed)
			if st.DiskUsed >= 95 {
				a.Severity = "critical"
				a.Message += "; when it fills, new events can no longer be recorded"
			}
			out = append(out, a)
		}
		if n.LastSeen != nil && now.Sub(*n.LastSeen) >= nodeSilence {
			minutes := int(now.Sub(*n.LastSeen).Round(time.Minute).Minutes())
			out = append(out, alert{Severity: "warning", Category: "node", Code: "node.offline",
				Message: fmt.Sprintf("%s (%s) has not reported for %d minutes: it is cut off from the management node, or down",
					who, n.Site, minutes),
				Node: n.ID, Site: n.Site, Minutes: minutes})
		}
		if st.Details.RadiusCertificate != "" && slices.Contains(n.Services, "radius") {
			out = append(out, alert{Severity: "warning", Category: "certificate", Code: "node.radius_certificate",
				Message: fmt.Sprintf("%s (%s): %s", who, n.Site, st.Details.RadiusCertificate),
				Node:    n.ID, Site: n.Site})
		}
		// A protocol service that is not answering: the agent is up, but
		// nothing at this node serves devices.
		services := make([]string, 0, len(st.ServiceStatus))
		for svc := range st.ServiceStatus {
			services = append(services, svc)
		}
		sort.Strings(services)
		for _, svc := range services {
			if st.ServiceStatus[svc].Reporting {
				continue
			}
			out = append(out, alert{Severity: "critical", Category: "node", Code: "node.service_down",
				Message: fmt.Sprintf("%s (%s): its %s service is not answering; devices at this site may not be authenticated",
					who, n.Site, svc),
				Node: n.ID, Site: n.Site, Kind: svc})
		}
		// An identity source that cannot be reached.
		var sources []store.SourceHealth
		for _, svc := range services {
			sources = append(sources, st.ServiceStatus[svc].Sources...)
		}
		sort.Slice(sources, func(i, j int) bool { return sources[i].Name < sources[j].Name })
		for _, src := range sources {
			if src.State != "down" {
				continue
			}
			out = append(out, alert{Severity: "warning", Category: "node", Code: "node.source_down",
				Message: fmt.Sprintf("%s (%s) cannot reach its identity source %s: %d attempts in a row failed; logins go on with the sources after it",
					who, n.Site, src.Name, src.Failures),
				Node: n.ID, Site: n.Site, Source: src.Name, Failures: src.Failures})
		}
		kinds := make([]string, 0, len(st.Details.Gaps))
		for kind := range st.Details.Gaps {
			kinds = append(kinds, kind)
		}
		sort.Strings(kinds)
		for _, kind := range kinds {
			g := st.Details.Gaps[kind]
			a := alert{Severity: "warning", Category: "node", Code: "node.gap",
				Node: n.ID, Site: n.Site, Kind: kind, Acked: int64(g.Acked), Next: int64(g.Next)}
			if a.Lost = a.Next - a.Acked - 1; a.Lost > 0 {
				a.Message = fmt.Sprintf("%s (%s) cannot forward its %s events: %d are missing before No. %d; resync the node",
					who, n.Site, kind, a.Lost, a.Next)
			} else {
				a.Lost = 0
				a.Message = fmt.Sprintf("%s (%s) numbers its %s events from No. %d again; resync the node",
					who, n.Site, kind, a.Next)
			}
			out = append(out, a)
		}
	}
	return out
}

// ── node ──

// handleNodeEnroll trades a pending enrollment token for a node token.
func (s *Server) handleNodeEnroll(w http.ResponseWriter, r *http.Request) {
	d := s.dist()
	if d == nil {
		writeErr(w, http.StatusNotImplemented, "node management not configured")
		return
	}
	var req struct {
		EnrollToken string   `json:"enroll_token"`
		Services    []string `json:"services"`
		Version     string   `json:"version"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.EnrollToken == "" {
		writeErr(w, http.StatusBadRequest, "enroll_token is required")
		return
	}
	enrollHash := tokenHash(req.EnrollToken)
	n, err := d.NodeByEnroll(r.Context(), enrollHash)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusUnauthorized, "unknown, used or expired enrollment token")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "enrollment lookup failed")
		return
	}
	services := []string{}
	for _, svc := range req.Services {
		if svc == "tacacs" || svc == "radius" {
			services = append(services, svc)
		}
	}
	token, hash, err := newToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token generation failed")
		return
	}
	if err := d.EnrollNode(r.Context(), n.ID, enrollHash, hash, services, req.Version); err != nil {
		// Not found: the token was used in the meantime, by someone else.
		writeErr(w, http.StatusUnauthorized, "unknown, used or expired enrollment token")
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), userKey, "node:"+n.ID))
	s.audit(r, "node.enroll", map[string]any{"id": n.ID, "site": n.Site})
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id": n.ID, "site": n.Site, "name": n.Name, "services": services, "node_token": token,
	})
}

// configHub wakes the configuration long-polls when the configuration
// version may have changed. A waiter takes the current channel and blocks
// on it; a change closes that channel and hands out a new one.
type configHub struct {
	mu sync.Mutex
	ch chan struct{}
}

func (h *configHub) wait() <-chan struct{} {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ch == nil {
		h.ch = make(chan struct{})
	}
	return h.ch
}

func (h *configHub) fire() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ch != nil {
		close(h.ch)
	}
	h.ch = make(chan struct{})
}

// handleNodeConfig gives a node its configuration. With ?version=N and no
// change since, it holds the request up to ?wait= seconds for one, so a
// connected node learns of a change within seconds while only ever
// making outbound requests.
func (s *Server) handleNodeConfig(w http.ResponseWriter, r *http.Request) {
	d := s.dist()
	nodeTokenHash := tokenHash(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	q := r.URL.Query()
	var since int64
	if v := q.Get("version"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &since); err != nil {
			writeErr(w, http.StatusBadRequest, "version must be a number")
			return
		}
	}
	wait := time.Duration(0)
	if v := q.Get("wait"); v != "" {
		var secs float64
		if _, err := fmt.Sscanf(v, "%g", &secs); err != nil || secs < 0 {
			writeErr(w, http.StatusBadRequest, "wait must be a number of seconds")
			return
		}
		if secs > 60 {
			secs = 60
		}
		wait = time.Duration(secs * float64(time.Second))
	}
	deadline := time.Now().Add(wait)
	for {
		version, err := s.Store.ConfigVersion(r.Context())
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "config version read failed")
			return
		}
		if version != since {
			cfg, loadedVersion, err := s.Store.LoadConfig(r.Context())
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "config load failed")
				return
			}
			sites, err := d.ListSites(r.Context())
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "site list failed")
				return
			}
			// A long poll can span a site rename, a protocol change or revocation.
			n, err := d.NodeByToken(r.Context(), nodeTokenHash)
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, 401, "invalid node token")
				return
			}
			if err != nil {
				writeErr(w, 500, "node lookup failed")
				return
			}
			settings := siteSettingsOf(sites, n.Site)
			cfg = configForSite(cfg, n.Site, settings)
			cfg = portalGatewayConfigForNode(cfg)
			if db, ok := s.Store.(accountingTargetStore); ok && slices.Contains(n.Services, "radius") {
				targets, err := db.AccountingTargets(r.Context(), n.Site)
				if err != nil {
					writeErr(w, 500, "accounting target lookup failed")
					return
				}
				for _, t := range targets {
					if t.Enabled {
						cfg.Site.AccountingTargets = append(cfg.Site.AccountingTargets, t)
					}
				}
			}
			// Application secrets and password verifiers belong only in config.site,
			// never in the compatibility settings field or the site inventory.
			siteSettings := cfg.Site
			cfgSite := *siteSettings
			cfg.Site = &cfgSite
			if ps := cfg.Portal; ps != nil && (ps.Enabled || ps.GatewayEnabled) && slices.Contains(n.Services, "radius") {
				apps, err := s.portalAppsForNode(r.Context(), n.Site, ps)
				if err != nil {
					writeErr(w, 500, "site application lookup failed")
					return
				}
				cfg.Site.PortalApps = apps
			}
			if cfg.Portal != nil && cfg.Portal.AnyPortal(model.PortalSettings.AcceptsGuestPasses) && (cfg.Portal.Enabled || cfg.Portal.GatewayEnabled) && slices.Contains(n.Services, "radius") {
				if st, ok := s.Store.(portalPassSource); ok {
					passes, err := st.ActivePortalPasses(r.Context(), n.Site, nodeTokenHash)
					if err != nil {
						writeErr(w, 500, "site visitor account lookup failed")
						return
					}
					cfg.Site.PortalPasses = passes
				}
			}
			portal, flows := cfg.Portal.NodeView()
			if portal != nil && (portal.Enabled || portal.GatewayEnabled) && slices.Contains(n.Services, "radius") {
				if provider, ok := s.Store.(interface {
					PortalRecipients(context.Context, model.PortalSettings) ([]model.PortalRecipient, error)
				}); ok {
					for _, profile := range snapshot.PortalNotificationProfiles(cfg) {
						recipients, err := provider.PortalRecipients(r.Context(), profile)
						if err != nil {
							writeErr(w, 500, "site reviewer lookup failed")
							return
						}
						flow := flows[profile.Path()]
						// Limit even an over-broad provider response to active,
						// individually authorized accounts on this profile.
						for _, to := range recipients {
							if !model.AccessBlocked(false, to.ExpiresAt) && maildelivery.Address(to.Address) &&
								profile.AllowsSponsor(to.Principal, nil, to.Source, to.Principal) {
								flow.Recipients = append(flow.Recipients, to)
							}
						}
						flows[profile.Path()] = flow
					}
				}
			}
			cfg.Portal = portal
			originalPolicies := cfg.NodeEndpointPolicies()
			writeJSON(w, http.StatusOK, nodeSnapshot{
				EndpointPolicies: originalPolicies,
				Version:          loadedVersion, Changed: true, Site: n.Site, Node: n.ID,
				Settings: siteSettings, Config: cfg, PortalFlows: flows,
			})
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			writeJSON(w, http.StatusOK, map[string]any{"version": version, "changed": false})
			return
		}
		select {
		case <-r.Context().Done():
			return // the node went away; it will ask again
		case <-time.After(remaining):
		case <-s.hub.wait():
		}
	}
}

// Nodes that only understand gateway groups can apply the same selection.
// The group belongs to the distributed snapshot and uses a name absent from
// inventory and policy conditions.
func portalGatewayConfigForNode(cfg model.Config) model.Config {
	if cfg.Portal == nil || !cfg.Portal.GatewayEnabled || len(cfg.Portal.GatewayDevices) == 0 {
		return cfg
	}
	portal := *cfg.Portal
	used := map[string]bool{portal.DeviceGroup: true, portal.GatewayGroup: true}
	for _, device := range cfg.Devices {
		for _, group := range device.Groups {
			used[group] = true
		}
	}
	for _, policy := range cfg.Policies {
		for _, group := range policy.Match.DeviceGroups {
			used[group] = true
		}
		for _, rule := range policy.Match.Rules {
			if rule.Field == "device_groups" {
				for _, group := range rule.Values {
					used[group] = true
				}
			}
		}
	}
	const name = "halocta-portal-gateway"
	group := name
	for suffix := 2; used[group]; suffix++ {
		group = fmt.Sprintf("%s-%d", name, suffix)
	}
	cfg.Devices = slices.Clone(cfg.Devices)
	for i, device := range cfg.Devices {
		if slices.Contains(portal.GatewayDevices, device.Name) {
			cfg.Devices[i].Groups = append(slices.Clone(device.Groups), group)
		}
	}
	portal.GatewayGroup = group
	cfg.Portal = &portal
	return cfg
}

// handleNodeHeartbeat records what a node reports and answers with the
// current configuration version, so a node that missed a change learns
// of it without waiting for its next poll.
func (s *Server) handleNodeHeartbeat(w http.ResponseWriter, r *http.Request) {
	n := nodeOf(r)
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var st store.NodeStatus
	if err := decode(r, &st); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if st.NetworkInterfaces != nil {
		if err := model.ValidateNodeInterfaces(*st.NetworkInterfaces); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	for name, service := range st.ServiceStatus {
		if service.Portal != nil && (name != "radius" || !slices.Contains(n.Services, "radius") || !service.Portal.Valid()) {
			service.Portal = nil
			st.ServiceStatus[name] = service
		}
	}
	if err := s.dist().NodeHeartbeat(r.Context(), n.ID, st); err != nil {
		writeErr(w, http.StatusInternalServerError, "heartbeat failed")
		return
	}
	if !s.advanceMFA(w, r) {
		return
	}
	version, err := s.Store.ConfigVersion(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "config version read failed")
		return
	}
	answer := map[string]any{"config_version": version}
	if n.ServiceRevision > 0 {
		answer["service_revision"] = n.ServiceRevision
		answer["services"] = n.Services
	}
	if slices.Contains(n.Services, "radius") {
		if ca, _, settings, err := s.radiusCertificateCA(r.Context()); err == nil {
			answer["radius_eap"] = radiusCertificateConfig(n, ca, settings)
		}
	}
	writeJSON(w, http.StatusOK, answer)
}

// handleNodeEvents stores a batch a node forwarded and acknowledges the
// highest sequence number it now has. A gap is answered with 409 and the
// number the node must continue from.
func (s *Server) handleNodeEvents(w http.ResponseWriter, r *http.Request) {
	n := nodeOf(r)
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	var req struct {
		Kind   string            `json:"kind"`
		Events []store.NodeEvent `json:"events"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	known := false
	for _, k := range store.NodeKinds {
		known = known || k == req.Kind
	}
	if !known {
		writeErr(w, http.StatusBadRequest, "kind must be one of "+strings.Join(store.NodeKinds, ", "))
		return
	}
	if req.Kind == "dhcp-observation" && len(req.Events) > 1024 {
		writeErr(w, 400, "DHCP batch exceeds 1024 observations")
		return
	}
	if len(req.Events) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"acked": 0})
		return
	}
	acked, err := s.dist().IngestNodeEvents(r.Context(), n.ID, n.Site, req.Kind, req.Events)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "node not found")
	case errors.Is(err, store.ErrEventGap):
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":  fmt.Sprintf("events do not continue from acknowledged sequence %d", acked),
			"acked":  acked,
			"gap":    true,
			"detail": "continue from the next sequence number, or ask an administrator to resync this node",
		})
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "events not stored")
	default:
		writeJSON(w, http.StatusOK, map[string]any{"acked": acked})
	}
}
