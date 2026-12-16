package adminapi

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"halocta/internal/coa"
	"halocta/internal/store"
)

type radiusCommandStore interface {
	EnqueueRadiusDisconnect(context.Context, int64) (int64, error)
	ClaimRadiusDisconnect(context.Context, string, string, string) (*coa.Command, error)
	FinishRadiusDisconnect(context.Context, string, int64, string, string) (bool, error)
	RadiusDisconnectResult(context.Context, int64) (coa.Result, error)
}

func (s *Server) queueSiteDisconnect(w http.ResponseWriter, r *http.Request, id string) {
	db, ok := s.Store.(radiusCommandStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "site RADIUS disconnect is unavailable")
		return
	}
	sessionID, err := strconv.ParseInt(id, 10, 64)
	if err != nil || sessionID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid site session ID")
		return
	}
	job, err := db.EnqueueRadiusDisconnect(r.Context(), sessionID)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "session has ended or its node is unavailable")
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "could not queue RADIUS disconnect")
	default:
		s.commandHub.fire()
		s.audit(r, "session.disconnect.request", map[string]any{"session": sessionID, "command": job})
		writeJSON(w, http.StatusAccepted, map[string]any{"command_id": job, "status": "pending"})
	}
}

func (s *Server) handleDisconnectResult(w http.ResponseWriter, r *http.Request) {
	db, ok := s.Store.(radiusCommandStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "site RADIUS disconnect is unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid command ID")
		return
	}
	result, err := db.RadiusDisconnectResult(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "disconnect command not found")
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "disconnect command lookup failed")
	default:
		writeJSON(w, http.StatusOK, result)
	}
}

func (s *Server) handleNodeCommandNext(w http.ResponseWriter, r *http.Request) {
	db, ok := s.Store.(radiusCommandStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "site RADIUS disconnect is unavailable")
		return
	}
	node := nodeOf(r)
	if !slices.Contains(node.Services, "radius") {
		writeErr(w, http.StatusForbidden, "node does not run RADIUS")
		return
	}
	var req struct {
		Claim string `json:"claim"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&req) != nil {
		writeErr(w, http.StatusBadRequest, "invalid command claim")
		return
	}
	if nonce, err := hex.DecodeString(req.Claim); err != nil || len(nonce) != 16 {
		writeErr(w, http.StatusBadRequest, "invalid command claim")
		return
	}
	bearer := tokenHash(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	timeout := time.NewTimer(6 * time.Second)
	defer timeout.Stop()
	for {
		wake := s.commandHub.wait()
		command, err := db.ClaimRadiusDisconnect(r.Context(), node.ID, bearer, req.Claim)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "disconnect command lookup failed")
			return
		}
		if command != nil {
			writeJSON(w, http.StatusOK, command)
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-timeout.C:
			w.WriteHeader(http.StatusNoContent)
			return
		case <-wake:
		}
	}
}

func (s *Server) handleNodeCommandResult(w http.ResponseWriter, r *http.Request) {
	db, ok := s.Store.(radiusCommandStore)
	if !ok {
		writeErr(w, http.StatusNotImplemented, "site RADIUS disconnect is unavailable")
		return
	}
	var result coa.Result
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&result) != nil ||
		(result.Status != "acked" && result.Status != "failed") || len(result.Error) > 1024 {
		writeErr(w, http.StatusBadRequest, "invalid disconnect result")
		return
	}
	node := nodeOf(r)
	changed, err := db.FinishRadiusDisconnect(r.Context(), node.ID, id, result.Status, result.Error)
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "no matching disconnect command")
	case err != nil:
		writeErr(w, http.StatusInternalServerError, "disconnect result save failed")
	default:
		if changed {
			s.audit(r, "session.disconnect.result", map[string]any{"command": id, "status": result.Status, "error": result.Error})
		}
		w.WriteHeader(http.StatusNoContent)
	}
}
