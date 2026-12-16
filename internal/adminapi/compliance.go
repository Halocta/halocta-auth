package adminapi

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"halocta/internal/compliance"
	"halocta/internal/store"
)

// ── the security-compliance module ──
//
// The module is internal/compliance; this is its settings, its doings
// over HTTP, and the hour's work that keeps keys from growing old. How
// each device's key stands, and what can be done to it, is with the
// devices.

// keyStore is the optional key-management extension of AdminStore: what
// devices' keys, their changes and the accounts to log in with need.
type keyStore interface {
	compliance.Store
	ListProfiles(ctx context.Context) ([]store.ManagementProfile, error)
	UpsertProfile(ctx context.Context, m store.ManagementProfile) error
	DeleteProfile(ctx context.Context, name string) error
	TouchTacacsKey(ctx context.Context, name string, at time.Time) error
	AcceptHostKey(ctx context.Context, name, hostKey string) error
}

func (s *Server) keys() keyStore {
	if k, ok := s.Store.(keyStore); ok {
		return k
	}
	return nil
}

// registerKeys mounts what has to do with devices' keys: the module's
// settings and its hour's work, what is done to a device's key — each on
// the device's own route, where the device list reaches it — the accounts
// the platform logs in to devices with, and the login test.
func (s *Server) registerKeys() {
	m := s.mux
	m.HandleFunc("GET /v1/compliance", s.auth(s.handleComplianceReport))
	m.HandleFunc("GET /v1/compliance/policy", s.auth(s.handleCompliancePolicyGet))
	m.HandleFunc("PUT /v1/compliance/policy", s.auth(s.handleCompliancePolicyPut))
	m.HandleFunc("POST /v1/compliance/run", s.auth(s.handleComplianceRun))
	m.HandleFunc("POST /v1/devices/{name}/keys/tacacs/rotate", s.auth(s.handleComplianceRotate))
	m.HandleFunc("POST /v1/devices/{name}/keys/tacacs/deploy", s.auth(s.handleComplianceDeploy))
	m.HandleFunc("GET /v1/management-profiles", s.auth(s.handleProfileList))
	m.HandleFunc("POST /v1/management-profiles", s.auth(s.handleProfileUpsert))
	m.HandleFunc("DELETE /v1/management-profiles/{name}", s.auth(s.handleProfileDelete))
	m.HandleFunc("POST /v1/devices/{name}/management/test", s.auth(s.handleManagementTest))
	m.HandleFunc("POST /v1/devices/{name}/keys/tacacs/date", s.auth(s.handleKeyDate))
	m.HandleFunc("DELETE /v1/devices/{name}/keys/tacacs/previous", s.auth(s.handleKeyPreviousDrop))
	m.HandleFunc("POST /v1/keys/generate", s.auth(s.handleKeyGenerate))
}

// A run of the module, or a change it makes, is bounded in time: a device
// that does not answer must not hold an administrator's request forever.
const keyWorkTime = 5 * time.Minute

func (s *Server) handleComplianceReport(w http.ResponseWriter, r *http.Request) {
	if s.rotator == nil {
		writeErr(w, http.StatusNotImplemented, "the compliance module is not configured")
		return
	}
	rep, err := s.rotator.Report(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "compliance report failed")
		return
	}
	counts := map[string]int{}
	for state, n := range rep.Counts() {
		counts[string(state)] = n
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": rep.Policy, "devices": rep.Devices, "counts": counts})
}

func (s *Server) handleCompliancePolicyGet(w http.ResponseWriter, r *http.Request) {
	policy, err := s.policy(r.Context())
	if err != nil {
		writeErr(w, http.StatusNotImplemented, "the compliance module is not configured")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy})
}

func (s *Server) handleCompliancePolicyPut(w http.ResponseWriter, r *http.Request) {
	if s.rotator == nil {
		writeErr(w, http.StatusNotImplemented, "the compliance module is not configured")
		return
	}
	var p compliance.Policy
	if err := decode(r, &p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.rotator.SetPolicy(r.Context(), p); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	policy, _ := s.rotator.Policy(r.Context())
	s.audit(r, "compliance.policy", map[string]any{
		"enabled": policy.Enabled, "auto_rotate": policy.AutoRotate, "every_days": policy.EveryDays,
		"overlap_days": policy.OverlapDays, "expire_previous": policy.ExpirePrevious, "retry_hours": policy.RetryHours,
		"batch": policy.Batch})
	writeJSON(w, http.StatusOK, map[string]any{"policy": policy})
}

// handleComplianceRun does the module's work now, whatever the hour.
func (s *Server) handleComplianceRun(w http.ResponseWriter, r *http.Request) {
	if s.rotator == nil {
		writeErr(w, http.StatusNotImplemented, "the compliance module is not configured")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), keyWorkTime)
	defer cancel()
	done, err := s.rotator.Run(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "compliance run failed")
		return
	}
	if len(done.Started) > 0 || len(done.Written) > 0 || len(done.Ended) > 0 {
		s.audit(r, "compliance.run", map[string]any{
			"started": len(done.Started), "written": len(done.Written), "ended": len(done.Ended), "failed": len(done.Failed)})
	}
	writeJSON(w, http.StatusOK, done)
}

// keyWork answers a change the module was asked for on a device, named
// in the route.
func (s *Server) keyWork(w http.ResponseWriter, r *http.Request, action string,
	work func(ctx context.Context, name string) (compliance.Status, error)) {
	if s.rotator == nil {
		writeErr(w, http.StatusNotImplemented, "the compliance module is not configured")
		return
	}
	name, _ := url.PathUnescape(r.PathValue("name"))
	ctx, cancel := context.WithTimeout(r.Context(), keyWorkTime)
	defer cancel()
	before, _ := s.rotator.Status(ctx, name)
	status, err := work(ctx, name)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeErr(w, http.StatusNotFound, "device not found")
		case errors.Is(err, compliance.ErrOff):
			writeErr(w, http.StatusConflict, "the compliance module is switched off")
		case errors.Is(err, compliance.ErrOpen):
			writeErr(w, http.StatusConflict, "a change of key is already under way for this device")
		case errors.Is(err, compliance.ErrNoKey):
			writeErr(w, http.StatusConflict, "the device has no key of its own")
		case errors.Is(err, compliance.ErrNotManaged):
			writeErr(w, http.StatusConflict, "the platform has no account to log in to this device with")
		default:
			writeErr(w, http.StatusInternalServerError, "compliance work failed")
		}
		return
	}
	s.audit(r, action, map[string]any{"device": name,
		"was": string(before.State), "now": string(status.State), "error": status.Error})
	writeJSON(w, http.StatusOK, map[string]any{"status": status})
}

// handleComplianceRotate replaces a device's key at once.
func (s *Server) handleComplianceRotate(w http.ResponseWriter, r *http.Request) {
	s.keyWork(w, r, "compliance.rotate", s.rotator.RotateNow)
}

// handleComplianceDeploy writes a device's current key into it at once.
func (s *Server) handleComplianceDeploy(w http.ResponseWriter, r *http.Request) {
	s.keyWork(w, r, "compliance.deploy", s.rotator.DeployNow)
}

// handleKeyDate dates a device's key from today, for one set before when
// that was kept track of — on an administrator's word.
func (s *Server) handleKeyDate(w http.ResponseWriter, r *http.Request) {
	ks := s.keys()
	if ks == nil {
		writeErr(w, http.StatusNotImplemented, "device key management is not configured")
		return
	}
	name := r.PathValue("name")
	if err := ks.TouchTacacsKey(r.Context(), name, time.Now()); mapStoreErr(w, err, "device") {
		return
	}
	s.audit(r, "device.tacacs_key_dated", map[string]any{"name": name})
	s.configChanged(r)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleKeyPreviousDrop ends a change of key on an administrator's word:
// the key before the device's current one is no longer accepted.
func (s *Server) handleKeyPreviousDrop(w http.ResponseWriter, r *http.Request) {
	ks := s.keys()
	if ks == nil {
		writeErr(w, http.StatusNotImplemented, "device key management is not configured")
		return
	}
	name := r.PathValue("name")
	if err := ks.ClearTacacsPrevious(r.Context(), name); mapStoreErr(w, err, "change of key") {
		return
	}
	s.audit(r, "device.tacacs_previous_dropped", map[string]any{"name": name})
	s.configChanged(r)
	w.WriteHeader(http.StatusNoContent)
}

// handleKeyGenerate makes a key for an administrator to give a device.
func (s *Server) handleKeyGenerate(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"key": compliance.NewKey()})
}

// RunCompliance does the compliance module's work when due, until ctx is
// done: the first time after a moment — letting the rest of the node come
// up — then every interval. It does nothing while the module is switched
// off.
func (s *Server) RunCompliance(ctx context.Context, first, every time.Duration) {
	if s.rotator == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(first):
		}
		run, cancel := context.WithTimeout(ctx, keyWorkTime)
		done, err := s.rotator.Run(run)
		cancel()
		switch {
		case err != nil && !errors.Is(err, context.Canceled):
			s.Log.Error("compliance run failed", "err", err)
		case !done.Off:
			s.Log.Info("compliance run", "started", len(done.Started), "written", len(done.Written),
				"ended", len(done.Ended), "failed", len(done.Failed))
		}
		first = every
	}
}
