package adminapi

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"halocta/internal/store"
	"slices"
)

type softwareStore interface {
	SoftwareUpdates(context.Context) (map[string]store.SoftwareUpdate, error)
	PendingSoftware(context.Context, string) (store.SoftwareUpdate, error)
	QueueSoftwareUpdate(context.Context, string, string, string) error
	SoftwareResult(context.Context, string, string, string, string) error
}

// ReleaseDigest identifies the immutable runtime mounted by the release operator.
func ReleaseDigest(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func (s *Server) queueSoftware(w http.ResponseWriter, r *http.Request) {
	if !certAdmin(r) {
		writeErr(w, 403, "administrator role required")
		return
	}
	db, ok := s.Store.(softwareStore)
	if !ok || s.SoftwareDigest == "" {
		writeErr(w, 503, "native release unavailable")
		return
	}
	var request struct {
		Digest string `json:"digest"`
	}
	if decode(r, &request) != nil || request.Digest != s.SoftwareDigest {
		writeErr(w, 409, "published release changed; refresh")
		return
	}
	job, _, err := newToken()
	if err != nil {
		writeErr(w, 500, "cannot create update request")
		return
	}
	id := r.PathValue("id")
	err = db.QueueSoftwareUpdate(r.Context(), id, job, s.SoftwareDigest)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 409, "node already current, updating, or requires an initial manual upgrade")
		return
	}
	if err != nil {
		writeErr(w, 500, "cannot queue software update")
		return
	}
	s.audit(r, "node.software.queue", map[string]any{"node": id, "digest": s.SoftwareDigest})
	writeJSON(w, 202, map[string]string{"state": "queued"})
}

func (s *Server) nodeSoftware(w http.ResponseWriter, r *http.Request) {
	db, ok := s.Store.(softwareStore)
	if !ok {
		writeErr(w, 503, "software updates unavailable")
		return
	}
	node := nodeOf(r)
	ctx := r.Context()
	if r.Method == "POST" {
		var u store.SoftwareUpdate
		if decode(r, &u) != nil || !slices.Contains([]string{"applying", "installed", "rolled_back", "failed"}, u.State) {
			writeErr(w, 400, "invalid update result")
			return
		}
		if err := db.SoftwareResult(ctx, node.ID, u.Job, u.Digest, u.State); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, 409, "update request changed")
			} else {
				writeErr(w, 500, "cannot record update")
			}
			return
		}
		w.WriteHeader(204)
		return
	}
	u, err := db.PendingSoftware(ctx, node.ID)
	if errors.Is(err, store.ErrNotFound) {
		w.WriteHeader(204)
		return
	}
	if err != nil {
		writeErr(w, 500, "cannot read update request")
		return
	}
	if r.PathValue("job") == "" {
		writeJSON(w, 200, u)
		return
	}
	if u.Job != r.PathValue("job") || s.SoftwareDigest != u.Digest || u.State != "applying" {
		writeErr(w, 409, "requested release is unavailable")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/gzip")
	http.ServeFile(w, r, s.NativeRelease.Runtime)
}
