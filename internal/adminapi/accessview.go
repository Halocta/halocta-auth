package adminapi

import (
	"context"
	"net/http"
	"sort"

	"halocta/internal/model"
	"halocta/internal/policy"
	"halocta/internal/store"
)

func (s *Server) accessSources(w http.ResponseWriter, r *http.Request) {
	role, _ := r.Context().Value(roleKey).(string)
	sources := []map[string]string{{"id": "local", "name": ""}}
	if s.ObservedStore != nil && isSuper(role) {
		sources = append(sources, map[string]string{"id": "observed", "name": s.ObservedName})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": sources})
}

func (s *Server) accessView(w http.ResponseWriter, r *http.Request) {
	view := s
	switch r.PathValue("source") {
	case "local":
	case "observed":
		role, _ := r.Context().Value(roleKey).(string)
		if s.ObservedStore == nil || !isSuper(role) {
			http.NotFound(w, r)
			return
		}
		// Resolve identity in the primary instance. Only the explicitly listed
		// read operations below can use the secondary database.
		view = &Server{Store: s.ObservedStore, Log: s.Log}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch r.PathValue("resource") {
	case "configuration":
		read := view.Store.LoadConfig
		if projected, ok := view.Store.(interface {
			LoadAccessConfig(context.Context) (model.Config, int64, error)
		}); ok {
			read = projected.LoadAccessConfig
		}
		cfg, version, err := read(r.Context())
		if err != nil {
			writeErr(w, 500, "cannot read access configuration")
			return
		}
		sort.Slice(cfg.Policies, func(i, j int) bool {
			a, b := cfg.Policies[i], cfg.Policies[j]
			if a.Priority == b.Priority {
				return a.Name < b.Name
			}
			return a.Priority < b.Priority
		})
		type device struct {
			AddressDescription string   `json:"address_description,omitempty"`
			AuthProtocols      []string `json:"auth_protocols,omitempty"`
			ParentDevice       string   `json:"parent_device,omitempty"`
			VDOM               string   `json:"vdom,omitempty"`
			Site               string   `json:"site,omitempty"`
			Name               string   `json:"name"`
			IP                 string   `json:"ip"`
			Vendor             string   `json:"vendor"`
			Groups             []string `json:"groups"`
		}
		devices := make([]device, 0, len(cfg.Devices))
		for _, d := range cfg.Devices {
			devices = append(devices, device{AddressDescription: d.AddressDescription, AuthProtocols: d.AuthProtocols, ParentDevice: d.ParentDevice, VDOM: d.VDOM, Site: d.Site, Name: d.Name, IP: d.IP, Vendor: d.Vendor, Groups: d.Groups})
		}
		shellProfiles := publicTacacsProfiles(cfg.TacacsProfiles)
		if !certAdmin(r) {
			cfg.Portal = portalWithoutApproverLists(cfg.Portal)
		}
		writeJSON(w, 200, map[string]any{"version": version, "devices": devices, "policies": cfg.Policies,
			"skipped":         policy.New(cfg.Policies, policyRefs(cfg)).Skipped,
			"radius_profiles": cfg.RadiusProfiles, "tacacs_profiles": shellProfiles,
			"command_sets": cfg.CommandSets, "portal": cfg.Portal})
	case "authlog":
		view.handleAuthLog(w, r)
	case "policy-activity":
		reader, ok := view.Store.(interface {
			PolicyActivity(context.Context) ([]store.PolicySiteHit, error)
		})
		if !ok {
			writeErr(w, 501, "policy activity unavailable")
			return
		}
		hits, err := reader.PolicyActivity(r.Context())
		if err != nil {
			writeErr(w, 500, "policy activity lookup failed")
			return
		}
		writeJSON(w, 200, map[string]any{"hits": hits})
	case "authzlog":
		view.handleAuthzLog(w, r)
	case "acct":
		view.handleAcct(w, r)
	case "sessions":
		view.handleSessions(w, r)
	default:
		http.NotFound(w, r)
	}
}
