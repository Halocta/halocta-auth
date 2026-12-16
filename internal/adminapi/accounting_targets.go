package adminapi

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgconn"
	"net/http"
	"halocta/internal/model"
	"halocta/internal/store"
	"regexp"
)

type accountingTargetStore interface {
	AccountingTargets(context.Context, string) ([]model.AccountingTarget, error)
	WriteAccountingTarget(context.Context, string, string, *model.AccountingTarget) error
}

var targetIDPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

func (s *Server) accountingTargets(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, 403, "需要管理员权限")
		return
	}
	db, ok := s.Store.(accountingTargetStore)
	if !ok {
		writeErr(w, 503, "计费转发存储不可用")
		return
	}
	site, id := r.PathValue("site"), r.PathValue("id")
	w.Header().Set("Cache-Control", "no-store")
	if id != "" && !targetIDPattern.MatchString(id) {
		writeErr(w, 400, "无效的目标 ID")
		return
	}
	if r.Method == "GET" {
		items, err := db.AccountingTargets(r.Context(), site)
		if mapStoreErr(w, err, "site") {
			return
		}
		for i := range items {
			items[i].Secret = ""
		}
		writeJSON(w, 200, items)
		return
	}
	var t *model.AccountingTarget
	if r.Method != "DELETE" {
		t = &model.AccountingTarget{}
		r.Body = http.MaxBytesReader(w, r.Body, 32768)
		if decode(r, t) != nil {
			writeErr(w, 400, "无效的转发配置")
			return
		}
		if err := t.Validate(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	err := db.WriteAccountingTarget(r.Context(), site, id, t)
	var pgerr *pgconn.PgError
	if errors.Is(err, store.ErrTargetSecret) {
		writeErr(w, 400, err.Error())
		return
	}
	if errors.As(err, &pgerr) {
		switch pgerr.Code {
		case "23505":
			writeErr(w, 409, "同站点已存在此名称或地址的目标")
			return
		case "23503":
			writeErr(w, 404, "站点不存在")
			return
		}
	}
	if mapStoreErr(w, err, "target") {
		return
	}
	if t != nil {
		id = t.ID
	}
	s.audit(r, "site.accounting-target."+r.Method, map[string]any{"site": site, "id": id})
	s.configChanged(r)
	writeJSON(w, 200, map[string]string{"id": id})
}
