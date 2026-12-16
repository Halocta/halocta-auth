package adminapi

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"halocta/internal/trial"
)

type trialStore interface {
	TrialStatus(context.Context) (trial.Status, error)
	ActivateTrial(context.Context, string) (trial.Status, error)
}

func trialError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, trial.ErrRestricted), errors.Is(err, trial.ErrCapacity):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, trial.ErrInstance), errors.Is(err, trial.ErrInvalid), errors.Is(err, trial.ErrExpired), errors.Is(err, trial.ErrFuture):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		return false
	}
	return true
}

func (s *Server) trialLicense(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	backend, ok := s.Store.(trialStore)
	if !ok {
		writeErr(w, 503, "trial status unavailable")
		return
	}
	var st trial.Status
	var err error
	if r.Method == http.MethodGet {
		st, err = backend.TrialStatus(r.Context())
		role, _ := r.Context().Value(roleKey).(string)
		if !isSuper(role) {
			st.Installation = ""
			if st.Claims != nil {
				c := *st.Claims
				c.Installation = ""
				c.Customer = ""
				st.Claims = &c
			}
		}
	} else {
		var body struct {
			License string `json:"license"`
		}
		r.Body = http.MaxBytesReader(w, r.Body, trial.MaxSize+256)
		if decode(r, &body) != nil || strings.TrimSpace(body.License) == "" {
			writeErr(w, 400, trial.ErrInvalid.Error())
			return
		}
		st, err = backend.ActivateTrial(r.Context(), strings.TrimSpace(body.License))
		if err == nil {
			s.audit(r, "trial.activate", map[string]any{"expires_at": st.Claims.ExpiresAt, "max_nodes": st.Claims.MaxNodes})
		}
	}
	if err != nil {
		if !trialError(w, err) {
			writeErr(w, 503, "trial status unavailable")
		}
		return
	}
	writeJSON(w, 200, st)
}
