package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"halocta/internal/model"
	"halocta/internal/store"
	"strings"
)

type ssoStore interface {
	SSOIssuer(context.Context) (string, error)
	SetSSOIssuer(context.Context, string) error
	SSOApplications(context.Context) ([]model.SSOApplication, error)
	SaveSSOApplication(context.Context, model.SSOApplication, string) error
	RotateSSOSecret(context.Context, string, string) error
}

func (s *Server) registerSSO() {
	s.mux.HandleFunc("GET /v1/sso/nodes", s.auth(s.ssoNodes))
	s.mux.HandleFunc("PUT /v1/sso/nodes", s.auth(s.ssoNodes))
	s.mux.HandleFunc("GET /v1/sso/adfs", s.auth(s.adfsSettings))
	s.mux.HandleFunc("PUT /v1/sso/adfs", s.auth(s.adfsSettings))
	s.mux.HandleFunc("PUT /v1/sso/provider", s.auth(s.ssoApplications))
	s.mux.HandleFunc("POST /v1/sso/icon-preview", s.auth(s.ssoIconPreview))
	for _, route := range []string{"GET /v1/sso/applications", "POST /v1/sso/applications", "PUT /v1/sso/applications/{id}", "POST /v1/sso/applications/{id}/rotate-secret"} {
		s.mux.HandleFunc(route, s.auth(s.ssoApplications))
	}
}

func (s *Server) ssoApplications(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	db, ok := s.Store.(ssoStore)
	if !ok {
		writeErr(w, 503, "应用配置存储不可用")
		return
	}
	ctx := r.Context()
	if r.Method == http.MethodGet {
		apps, err := db.SSOApplications(ctx)
		if mapStoreErr(w, err, "application") {
			return
		}
		issuer, err := db.SSOIssuer(ctx)
		if mapStoreErr(w, err, "issuer") {
			return
		}
		if issuer == "" {
			issuer = os.Getenv("HALOCTA_SSO_ISSUER")
		}
		writeJSON(w, 200, map[string]any{"applications": apps, "issuer": issuer})
		return
	}
	if r.URL.Path == "/v1/sso/provider" {
		var req struct {
			Issuer       string  `json:"issuer"`
			PublicDomain *string `json:"public_domain,omitempty"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if decode(r, &req) != nil {
			writeErr(w, 400, "无效的 SSO 设置")
			return
		}
		if req.PublicDomain != nil {
			issuer, valid := model.SSOIssuerForDomain(*req.PublicDomain)
			if !valid || req.Issuer != "" {
				writeErr(w, 400, "请输入 SSO 域名，可附带 HTTPS 端口，例如 sso.example.com:9443")
				return
			}
			req.Issuer = issuer
		}
		if !model.ValidSSOIssuer(req.Issuer) {
			writeErr(w, 400, "请使用 HTTPS 地址，路径为 /employee/oidc")
			return
		}
		s.originWrites.Lock()
		defer s.originWrites.Unlock()
		guest, err := s.guestDefault(ctx)
		if err != nil {
			writeErr(w, 500, "无法核对访客入口")
			return
		}
		console, _ := model.NormalizeSystemOrigin(s.NativeRelease.Management)
		origin, ok := model.NormalizeSystemOrigin(strings.TrimSuffix(req.Issuer, "/employee/oidc"))
		if !ok || origin == console || origin == guest {
			writeErr(w, 400, "员工登录须使用独立于管理台和访客入口的 HTTPS 地址")
			return
		}
		used, err := s.portalOriginInUse(ctx, origin)
		if err != nil {
			writeErr(w, 500, "无法核对门户独立域名")
			return
		}
		if used {
			writeErr(w, 400, "员工登录不能使用门户独立域名")
			return
		}
		if mapStoreErr(w, db.SetSSOIssuer(ctx, req.Issuer), "issuer") {
			return
		}
		s.audit(r, "sso.provider.update", map[string]any{"issuer": req.Issuer})
		writeJSON(w, 200, req)
		return
	}
	id := r.PathValue("id")
	var secret, hash string
	if r.Method == http.MethodPost {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			writeErr(w, 500, "密钥生成失败")
			return
		}
		secret = base64.RawURLEncoding.EncodeToString(raw[:])
		hash = fmt.Sprintf("%x", sha256.Sum256([]byte(secret)))
	}
	var err error
	var action string
	if r.Method == http.MethodPost && id != "" {
		err = db.RotateSSOSecret(ctx, id, hash)
		action = "sso.secret.rotate"
	} else {
		var a model.SSOApplication
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := decode(r, &a); err != nil {
			writeErr(w, 400, "无效的应用配置")
			return
		}
		if a.ManualSP != nil {
			if a.Protocol != "saml" {
				writeErr(w, 400, "手动 SP 参数仅适用于 SAML")
				return
			}
			generated, e := a.ManualSP.Metadata()
			if e != nil {
				writeErr(w, 400, e.Error())
				return
			}
			if a.Metadata != "" && a.Metadata != generated {
				writeErr(w, 400, "请选择手动配置或 XML 导入")
				return
			}
			a.Metadata = generated
		}
		if a.Protocol == "saml" && a.Enabled && a.Metadata == "" {
			writeErr(w, 400, "启用前请配置 SP Entity ID 和 ACS，或导入 SP 元数据")
			return
		}
		if err := a.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if r.Method == http.MethodPut && a.ID != id {
			writeErr(w, 400, "应用标识不可修改")
			return
		}
		if a.Protocol == "saml" {
			secret = ""
			a.Redirects = nil
		} else {
			a.Metadata = ""
		}
		id = a.ID
		err = db.SaveSSOApplication(ctx, a, hash)
		action = "sso.application.update"
		if r.Method == http.MethodPost {
			action = "sso.application.create"
		}
	}
	if errors.Is(err, store.ErrSSOExists) {
		writeErr(w, 409, err.Error())
		return
	}
	if mapStoreErr(w, err, "application") {
		return
	}
	s.audit(r, action, map[string]any{"client_id": id})
	reply := map[string]string{"id": id}
	if secret != "" {
		reply["client_secret"] = secret
	}
	writeJSON(w, 200, reply)
}
