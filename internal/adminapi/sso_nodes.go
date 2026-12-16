package adminapi

import (
	"context"
	"net/http"
	"halocta/internal/store"
	"regexp"
	"strings"
)

type ssoNodeStore interface {
	SSORoles(context.Context) ([]store.SSORole, error)
	AssignSSORole(context.Context, string, string, *string, bool) error
}

var ssoRoleName = regexp.MustCompile(`^(management|(site|sso)/[a-zA-Z0-9][a-zA-Z0-9._-]{0,99})$`)

func (s *Server) ssoNodes(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	db, ok := s.Store.(ssoNodeStore)
	if !ok {
		writeErr(w, 503, "节点配置不可用")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" {
		rows, e := db.SSORoles(r.Context())
		if mapStoreErr(w, e, "SSO nodes") {
			return
		}
		writeJSON(w, 200, rows)
		return
	}
	var req struct {
		Target  string  `json:"target"`
		Enabled *bool   `json:"enabled"`
		Site    *string `json:"site"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if decode(r, &req) != nil || req.Enabled == nil || !ssoRoleName.MatchString(req.Target) {
		writeErr(w, 400, "请选择有效节点")
		return
	}
	site, _ := strings.CutPrefix(req.Target, "site/")
	if !strings.HasPrefix(req.Target, "site/") {
		site = ""
	}
	if mapStoreErr(w, db.AssignSSORole(r.Context(), req.Target, site, req.Site, *req.Enabled), "SSO node") {
		return
	}
	s.audit(r, "sso.node.role", map[string]any{"target": req.Target, "enabled": *req.Enabled})
	w.WriteHeader(204)
}
