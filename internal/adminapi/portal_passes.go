package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/store"
)

type portalPassStore interface {
	ListPortalPasses(context.Context, string) ([]model.PortalPass, error)
	CreatePortalPass(context.Context, string, model.PortalPass) error
	RevokePortalPass(context.Context, string, string) error
}

type portalPassSource interface {
	ActivePortalPasses(ctx context.Context, site, tokenHash string) ([]model.PortalPass, error)
}

// Keep the management response separate from the node-only credential type.
type portalPassView struct {
	Username  string    `json:"username"`
	Minutes   int       `json:"minutes"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Server) handlePortalPasses(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	st, ok := s.Store.(portalPassStore)
	if !ok {
		writeErr(w, 503, "访客账号存储服务不可用")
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
			writeErr(w, 404, "站点或访客账号不存在，请刷新后重试")
		case errors.Is(err, store.ErrPortalPassExists):
			writeErr(w, 409, store.ErrPortalPassExists.Error())
		case errors.Is(err, store.ErrPortalPassInvalid):
			writeErr(w, 400, store.ErrPortalPassInvalid.Error())
		default:
			writeErr(w, 500, "访客账号操作失败，请稍后重试")
		}
		return true
	}
	if r.Method != http.MethodPost {
		passes, err := st.ListPortalPasses(r.Context(), site)
		if failed(err) {
			return
		}
		out := make([]portalPassView, 0, len(passes))
		for _, p := range passes {
			out = append(out, portalPassView{p.Username, p.Minutes, p.ExpiresAt.UTC()})
		}
		writeJSON(w, 200, map[string]any{"passes": out})
		return
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	decoder.DisallowUnknownFields()
	if strings.HasSuffix(r.URL.Path, "/revoke") {
		var req struct {
			Username string `json:"username"`
		}
		if decoder.Decode(&req) != nil || decoder.Decode(&struct{}{}) != io.EOF || !model.ValidLocalUsername(req.Username) {
			writeErr(w, 400, "请指定要撤销的访客账号")
			return
		}
		if failed(st.RevokePortalPass(r.Context(), site, req.Username)) {
			return
		}
		s.audit(r, "site.portal-pass.revoke", map[string]any{"site": site, "username": req.Username})
		s.configChanged(r)
		writeJSON(w, 200, map[string]bool{"revoked": true})
		return
	}
	var req struct {
		portalPassView
		Password string `json:"password"`
	}
	if decoder.Decode(&req) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		writeErr(w, 400, "请检查访客账号格式，连接时长须为整数，到期时间须包含日期、时间和时区")
		return
	}
	pass := model.PortalPass{Username: req.Username, Minutes: req.Minutes, ExpiresAt: req.ExpiresAt.UTC()}
	if err := pass.Validate(time.Now()); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !model.ValidPortalPassPassword(req.Password) {
		writeErr(w, 400, "密码须为 8–256 个 UTF-8 字节，不能全为空白或含控制字符")
		return
	}
	hash, err := identity.Hash(req.Password)
	if err != nil {
		writeErr(w, 500, "无法生成访客账号凭据")
		return
	}
	pass.Hash = hash
	if failed(st.CreatePortalPass(r.Context(), site, pass)) {
		return
	}
	s.audit(r, "site.portal-pass.create", map[string]any{"site": site, "username": pass.Username, "minutes": pass.Minutes, "expires_at": pass.ExpiresAt})
	s.configChanged(r)
	writeJSON(w, 201, req.portalPassView)
}
