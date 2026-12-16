package adminapi

import (
	"context"
	"errors"
	"net/http"
	"os"
	"halocta/internal/model"
	"halocta/internal/store"
	"strings"
)

type adfsStore interface {
	ADFS(context.Context, bool) (model.ADFSConnection, error)
	SaveADFS(context.Context, model.ADFSConnection, string) error
	SSOIssuer(context.Context) (string, error)
}

func (s *Server) adfsSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, 403, "需要管理员权限")
		return
	}
	db, ok := s.Store.(adfsStore)
	if !ok {
		writeErr(w, 503, "AD FS 存储不可用")
		return
	}
	ctx := r.Context()
	old, err := db.ADFS(ctx, false)
	if mapStoreErr(w, err, "AD FS") {
		return
	}
	if r.Method == "GET" {
		issuer, err := db.SSOIssuer(ctx)
		if mapStoreErr(w, err, "issuer") {
			return
		}
		if issuer == "" {
			issuer = os.Getenv("HALOCTA_SSO_ISSUER")
		}
		callback := ""
		if model.ValidSSOIssuer(issuer) {
			callback = strings.TrimSuffix(issuer, "/oidc") + "/federation/adfs/callback"
		}
		writeJSON(w, 200, map[string]any{"connection": old, "callback": callback})
		return
	}
	var req struct {
		model.ADFSConnection
		ClientSecret string `json:"client_secret"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if decode(r, &req) != nil {
		writeErr(w, 400, "无效的配置")
		return
	}
	if err = req.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Protocol == "saml" {
		md, _ := model.ParseSAMLMetadata(req.Metadata, true)
		req.Issuer = md.EntityID
		req.ClientID = ""
		req.Resource = ""
		req.CA = ""
		req.ClientSecret = ""
	} else {
		req.Metadata = ""
	}
	if req.Protocol != "saml" && req.ClientSecret == "" && (!old.HasSecret || old.Issuer != req.Issuer || old.ClientID != req.ClientID) {
		writeErr(w, 400, "首次配置或变更 AD FS 服务、Client ID 时需要填写客户端密钥")
		return
	}
	if req.Enabled {
		cfg, _, err := s.Store.LoadConfig(ctx)
		if mapStoreErr(w, err, "directory") {
			return
		}
		found := false
		for _, src := range cfg.IdentitySources {
			if src.Name == req.Source && src.Type == "ad" {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, 400, "请选择已配置的 AD 身份源")
			return
		}
	}
	err = db.SaveADFS(ctx, req.ADFSConnection, req.ClientSecret)
	if errors.Is(err, store.ErrADFSConflict) {
		writeErr(w, 409, err.Error())
		return
	}
	if mapStoreErr(w, err, "AD FS") {
		return
	}
	s.audit(r, "sso.adfs.update", map[string]any{"issuer": req.Issuer, "source": req.Source, "enabled": req.Enabled})
	w.WriteHeader(204)
}
