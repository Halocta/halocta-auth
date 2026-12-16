package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"halocta/internal/model"
	"halocta/internal/store"
)

type portalGrantStore interface {
	PortalGrant(context.Context, store.Node, string, model.PortalGrantRequest) (model.PortalGrantResult, error)
	ListPortalGrants(context.Context, string, string, string) ([]model.PortalGrant, bool, error)
	RevokePortalGrant(context.Context, string, string, string) error
}

func (s *Server) registerPortalGrants(m *http.ServeMux) {
	m.HandleFunc("POST /v1/node/portal-grant", s.nodeAuth(s.nodePortalGrant))
	m.HandleFunc("GET /v1/sites/{site}/portal-grants", s.auth(s.managePortalGrants))
	m.HandleFunc("POST /v1/sites/{site}/portal-grants/revoke", s.auth(s.managePortalGrants))
}

// The node identity, including its site, comes exclusively from the
// authenticated connection. Never accept an override in the payload.
func decodePortalGrant(w http.ResponseWriter, r *http.Request, dest any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	return dec.Decode(dest) == nil && dec.Decode(&struct{}{}) == io.EOF
}

func (s *Server) nodePortalGrant(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	node := nodeOf(r)
	if !slices.Contains(node.Services, "radius") || node.Site == "" {
		writeErr(w, 403, "RADIUS service required")
		return
	}
	var req model.PortalGrantRequest
	if r.URL.RawQuery != "" || !decodePortalGrant(w, r, &req) || !slices.Contains([]string{"reserve", "activate", "lookup", "check", "cancel"}, req.Action) {
		writeErr(w, 400, "invalid portal grant request")
		return
	}
	db, ok := s.Store.(portalGrantStore)
	if !ok {
		writeErr(w, 503, "portal grant store unavailable")
		return
	}
	hash := tokenHash(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	result, err := db.PortalGrant(r.Context(), node, hash, req)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, 403, "node or site unavailable")
	case err != nil:
		writeErr(w, 503, "portal grant store unavailable")
	default:
		writeJSON(w, 200, result)
	}
}

// Grant identifiers permit an exact compare-and-revoke. Network binding,
// quota owner keys and directory SIDs are private to the verifier.
type portalGrantView struct {
	ID            string     `json:"id"`
	Portal        string     `json:"portal"`
	MAC           string     `json:"mac"`
	Flow          string     `json:"flow"`
	Method        string     `json:"method"`
	Actor         string     `json:"actor"`
	Subject       string     `json:"subject"`
	Source        string     `json:"source"`
	EndpointGroup string     `json:"endpoint_group"`
	Policy        string     `json:"policy"`
	State         string     `json:"state"`
	CreatedAt     time.Time  `json:"created_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RememberUntil *time.Time `json:"remember_until,omitempty"`
}

var portalGrantID = regexp.MustCompile("^[0-9a-f]{32}$")

func (s *Server) managePortalGrants(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	perm := "portal.grants"
	if r.Method == http.MethodPost {
		perm = "portal.revoke"
	}
	if _, _, custom := customScope(r); !certAdmin(r) && !(custom && hasPermission(r, perm)) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	db, ok := s.Store.(portalGrantStore)
	if !ok {
		writeErr(w, 503, "终端授权存储服务不可用")
		return
	}
	site := r.PathValue("site")
	if !distNameRE.MatchString(site) {
		writeErr(w, 400, "无效的站点标识")
		return
	}
	failed := func(err error) bool {
		switch {
		case err == nil:
			return false
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, 404, "未找到指定站点或终端授权，请刷新后重试")
		default:
			writeErr(w, 503, "终端授权服务暂不可用")
		}
		return true
	}
	if r.Method == http.MethodPost {
		var req struct {
			Portal string `json:"portal"`
			ID     string `json:"id"`
		}
		if !decodePortalGrant(w, r, &req) || !model.ValidPortalSlug(req.Portal) || !portalGrantID.MatchString(req.ID) {
			writeErr(w, 400, "请指定要撤销的门户和终端授权")
			return
		}
		if failed(db.RevokePortalGrant(r.Context(), site, req.Portal, req.ID)) {
			return
		}
		s.audit(r, "site.portal-grant.revoke", map[string]any{"site": site, "portal": req.Portal, "id": req.ID})
		writeJSON(w, 200, map[string]bool{"revoked": true})
		return
	}
	paths := r.URL.Query()["portal"]
	if len(paths) != 1 || !model.ValidPortalSlug(paths[0]) {
		writeErr(w, 400, "请指定要查看的门户")
		return
	}
	var mac string
	if filter, ok := r.URL.Query()["mac"]; ok {
		if len(filter) == 1 {
			mac = model.RadioMAC(strings.TrimSpace(filter[0]))
		}
		if mac == "" {
			writeErr(w, 400, "请输入完整的终端 MAC 地址")
			return
		}
	}
	grants, truncated, err := db.ListPortalGrants(r.Context(), site, paths[0], mac)
	if failed(err) {
		return
	}
	out := make([]portalGrantView, 0, len(grants))
	for _, g := range grants {
		view := portalGrantView{ID: g.ID, Portal: g.Portal, MAC: g.MAC, Flow: g.Flow, Method: g.Method, Actor: g.Actor, Subject: g.Subject, Source: g.Source, EndpointGroup: g.EndpointGroup, Policy: g.Policy, State: g.State, CreatedAt: g.CreatedAt.UTC(), ExpiresAt: g.ExpiresAt.UTC()}
		if !g.RememberUntil.IsZero() {
			v := g.RememberUntil.UTC()
			view.RememberUntil = &v
		}
		out = append(out, view)
	}
	writeJSON(w, 200, map[string]any{"grants": out, "truncated": truncated})
}
