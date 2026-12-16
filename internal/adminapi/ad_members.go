package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"halocta/internal/adjoin"
	"halocta/internal/store"
	"slices"
	"strings"
)

type adMemberStore interface {
	ADMembers(context.Context, string) ([]adjoin.View, error)
	QueueADJoin(context.Context, string, string, string, adjoin.Target) error
	ADMemberPoll(context.Context, string, string, adjoin.Report) (*adjoin.Order, error)
}

func (s *Server) handleADMembers(w http.ResponseWriter, r *http.Request) {
	db, ok := s.Store.(adMemberStore)
	if !ok {
		writeErr(w, 501, "AD membership is unavailable")
		return
	}
	node := r.PathValue("id")
	if r.Method == "GET" {
		members, err := db.ADMembers(r.Context(), node)
		if err != nil {
			writeErr(w, 500, "could not read AD membership")
			return
		}
		writeJSON(w, 200, map[string]any{"members": members})
		return
	}
	var t adjoin.Target
	if err := decode(r, &t); err != nil || t.Account == "" || t.Source == "" || t.Machine == "" || t.Realm == "" {
		writeErr(w, 400, "select the observed AD membership")
		return
	}
	ticket, _, err := newToken()
	if err != nil {
		writeErr(w, 500, "could not create join request")
		return
	}
	err = db.QueueADJoin(r.Context(), node, r.PathValue("member"), ticket, t)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, 409, "refresh the node: membership changed, offline, or another join is in progress")
		return
	}
	if err != nil {
		writeErr(w, 500, "could not queue AD join")
		return
	}
	s.audit(r, "ad.join.request", map[string]any{"node": node, "join": r.PathValue("member"), "realm": t.Realm, "machine": t.Machine, "source": t.Source})
	writeJSON(w, 202, map[string]string{"status": "pending"})
}

func (s *Server) handleNodeADMember(w http.ResponseWriter, r *http.Request) {
	db, ok := s.Store.(adMemberStore)
	if !ok {
		writeErr(w, 501, "AD membership is unavailable")
		return
	}
	n := nodeOf(r)
	if !slices.Contains(n.Services, "radius") {
		writeErr(w, 403, "node does not serve RADIUS")
		return
	}
	var report adjoin.Report
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&report)
	if err != nil || !(distNameRE.MatchString(report.ID) || report.ID == adjoin.LegacyID) || report.Machine == "" || report.Realm == "" || !slices.Contains([]string{"joined", "unjoined", "trust_error", "checking", "check_timeout"}, report.State) || (report.Completed != "" && !slices.Contains([]string{"joined", "join_failed", "trust_error", "permission_denied", "credentials_or_permissions", "configuration_changed", "account_unavailable"}, report.Result)) {
		writeErr(w, 400, "invalid AD member report")
		return
	}
	order, err := db.ADMemberPoll(r.Context(), n.ID, tokenHash(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")), report)
	if err != nil {
		writeErr(w, 500, "could not update AD member")
		return
	}
	if report.Completed != "" {
		s.audit(r, "ad.join.result", map[string]any{"node": n.ID, "join": report.ID, "result": report.Result})
	}
	if order == nil {
		w.WriteHeader(204)
		return
	}
	writeJSON(w, 200, order)
}
