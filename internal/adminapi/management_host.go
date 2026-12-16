package adminapi

import (
	"context"
	"errors"
	"net/http"
	"halocta/internal/store"
)

type hostServiceStore interface {
	ManagementHost(context.Context) (store.ManagementHost, error)
	SetHostService(context.Context, string, bool, int64) error
}

func (s *Server) setHostService(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, 403, "administrator role required")
		return
	}
	id := r.PathValue("id")
	service := r.PathValue("service")
	if service != "tacacs" && service != "radius" && (service != "sso" || id != "") {
		writeErr(w, 400, "unsupported service")
		return
	}
	var req struct {
		Enabled  *bool  `json:"enabled"`
		Revision *int64 `json:"revision"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	if decode(r, &req) != nil || req.Enabled == nil || req.Revision == nil || *req.Revision < 0 {
		writeErr(w, 400, "enabled and revision are required")
		return
	}
	if id != "" {
		db, ok := s.Store.(interface {
			SetNodeService(context.Context, string, string, bool, int64) error
		})
		if !ok {
			writeErr(w, 503, "node services unavailable")
			return
		}
		err := db.SetNodeService(r.Context(), id, service, *req.Enabled, *req.Revision)
		if errors.Is(err, store.ErrHostServicesChanged) || errors.Is(err, store.ErrNodeServiceControl) {
			writeErr(w, 409, err.Error())
			return
		}
		if mapStoreErr(w, err, "node service") {
			return
		}
		s.hub.fire()
		s.audit(r, "node.service", map[string]any{"node": id, "service": service, "enabled": *req.Enabled})
		w.WriteHeader(http.StatusNoContent)
		return
	}
	h, ok := s.Store.(hostServiceStore)
	if !ok {
		writeErr(w, 503, "host services unavailable")
		return
	}
	err := h.SetHostService(r.Context(), service, *req.Enabled, *req.Revision)
	if errors.Is(err, store.ErrHostServicesChanged) {
		writeErr(w, 409, err.Error())
		return
	}
	if mapStoreErr(w, err, "host service") {
		return
	}
	s.audit(r, "node.management.service", map[string]any{"service": service, "enabled": *req.Enabled})
	w.WriteHeader(http.StatusNoContent)
}
