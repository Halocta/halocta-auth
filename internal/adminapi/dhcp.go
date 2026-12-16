package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"halocta/internal/model"
	"halocta/internal/store"
)

type dhcpStore interface {
	SiteDHCPLeases(context.Context, string, string, int, int) (store.DHCPLeasePage, error)
	SiteDHCP(context.Context, string) (model.DHCPConfig, error)
	SaveSiteDHCP(context.Context, string, model.DHCPConfig) (model.DHCPConfig, error)
	NodeDHCP(context.Context, string, string) (model.DHCPConfig, error)
	DHCPObservations(context.Context, string, string, string, int, int) (store.DHCPObservationPage, error)
}

func (s *Server) dhcpStore(w http.ResponseWriter) dhcpStore {
	w.Header().Set("Cache-Control", "no-store")
	db, ok := s.Store.(dhcpStore)
	if !ok {
		writeErr(w, 503, "DHCP 存储不可用")
		return nil
	}
	return db
}

func (s *Server) siteDHCP(w http.ResponseWriter, r *http.Request) {
	db := s.dhcpStore(w)
	if db == nil {
		return
	}
	site := r.PathValue("site")
	if r.Method == http.MethodGet {
		cfg, err := db.SiteDHCP(r.Context(), site)
		if !mapStoreErr(w, err, "site") {
			writeJSON(w, 200, cfg)
		}
		return
	}
	var req struct {
		Revision *int64              `json:"revision"`
		Networks []model.DHCPNetwork `json:"networks"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) || req.Revision == nil {
		writeErr(w, 400, "请提供有效的配置版本与网络列表")
		return
	}
	cfg := model.DHCPConfig{Revision: *req.Revision, Networks: req.Networks}
	if err := cfg.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg, err := db.SaveSiteDHCP(r.Context(), site, cfg)
	if mapStoreErr(w, err, "site") {
		return
	}
	if cfg.Revision != *req.Revision {
		s.audit(r, "site.dhcp.configure", map[string]any{"site": site, "revision": cfg.Revision, "networks": len(cfg.Networks)})
	}
	writeJSON(w, 200, cfg)
}

func (s *Server) nodeDHCP(w http.ResponseWriter, r *http.Request) {
	db := s.dhcpStore(w)
	if db == nil {
		return
	}
	node := nodeOf(r)
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	cfg, err := db.NodeDHCP(r.Context(), node.ID, tokenHash(token))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 401, "invalid node token")
		return
	}
	if !mapStoreErr(w, err, "node") {
		writeJSON(w, 200, cfg)
	}
}

func (s *Server) dhcpObservations(w http.ResponseWriter, r *http.Request) {
	db := s.dhcpStore(w)
	if db == nil {
		return
	}
	q := r.URL.Query()
	limit, offset := 50, 0
	var err error
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
	}
	if err == nil && q.Has("offset") {
		offset, err = strconv.Atoi(q.Get("offset"))
	}
	if !utf8.ValidString(q.Get("q")) || strings.IndexFunc(q.Get("q"), unicode.IsControl) >= 0 || !utf8.ValidString(q.Get("network")) || strings.IndexFunc(q.Get("network"), unicode.IsControl) >= 0 {
		writeErr(w, 400, "无效的筛选文本")
		return
	}
	if err != nil || limit < 1 || limit > 200 || offset < 0 || offset > 10000000 || len(q.Get("q")) > 255 || len(q.Get("network")) > 63 {
		writeErr(w, 400, "分页或筛选参数无效")
		return
	}
	page, err := db.DHCPObservations(r.Context(), r.PathValue("site"), q.Get("network"), q.Get("q"), limit, offset)
	if !mapStoreErr(w, err, "site") {
		writeJSON(w, 200, page)
	}
}

func (s *Server) siteDHCPLeases(w http.ResponseWriter, r *http.Request) {
	db := s.dhcpStore(w)
	if db == nil {
		return
	}
	q := r.URL.Query()
	network := q.Get("network")
	limit, offset := 50, 0
	var err error
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
	}
	if err == nil && q.Has("offset") {
		offset, err = strconv.Atoi(q.Get("offset"))
	}
	if err != nil || network == "" || len(network) > 63 || limit < 1 || limit > 200 || offset < 0 || offset > 10000000 {
		writeErr(w, 400, "请指定有效的作用域与分页参数")
		return
	}
	page, err := db.SiteDHCPLeases(r.Context(), r.PathValue("site"), network, limit, offset)
	if !mapStoreErr(w, err, "scope") {
		writeJSON(w, 200, page)
	}
}
