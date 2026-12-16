package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"halocta/internal/model"
)

// PortalGrants is available only through the local site agent. The sidecar
// never receives the node token or selects a management site.
type PortalGrants interface {
	PortalGrant(context.Context, model.PortalGrantRequest) (model.PortalGrantResult, error)
}

type NodePortalGrants string

var portalGrantHTTP = &http.Client{
	Timeout:       2500 * time.Millisecond,
	Transport:     &http.Transport{IdleConnTimeout: 90 * time.Second, MaxIdleConnsPerHost: 8},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (endpoint NodePortalGrants) PortalGrant(ctx context.Context, req model.PortalGrantRequest) (model.PortalGrantResult, error) {
	var denied model.PortalGrantResult
	data, err := json.Marshal(req)
	if err != nil || len(data) > 8192 {
		return denied, errors.New("invalid portal grant request")
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, string(endpoint), bytes.NewReader(data))
	if err != nil || !net.ParseIP(r.URL.Hostname()).IsLoopback() || r.URL.User != nil || r.URL.RawQuery != "" || r.URL.Fragment != "" {
		return denied, errors.New("portal grant service requires a loopback address")
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := portalGrantHTTP.Do(r)
	if err != nil {
		return denied, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return denied, fmt.Errorf("portal grant service HTTP %d", resp.StatusCode)
	}
	const maxResponse = 16 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	var reply struct {
		Allowed *bool              `json:"allowed"`
		Grant   *model.PortalGrant `json:"grant"`
		Reason  string             `json:"reason"`
	}
	if err != nil || len(raw) > maxResponse || json.Unmarshal(raw, &reply) != nil || reply.Allowed == nil || *reply.Allowed != (reply.Grant != nil) ||
		(reply.Grant != nil && !matchesPortalGrant(req, *reply.Grant)) {
		return denied, errors.New("invalid portal grant response")
	}
	return model.PortalGrantResult{Allowed: *reply.Allowed, Grant: reply.Grant, Reason: reply.Reason}, nil
}

// A successful HTTP response is not sufficient to authorize a station. An
// answer for a different network, binding or transaction must fail closed.
func matchesPortalGrant(req model.PortalGrantRequest, g model.PortalGrant) bool {
	want := req.Grant
	if g.Portal != want.Portal || g.Network != want.Network || g.MAC != want.MAC || g.Version != want.Version || g.ID == "" ||
		(req.Action != "lookup" && g.ID != want.ID) {
		return false
	}
	switch req.Action {
	case "reserve", "check":
		return g.State == "reserved" || g.State == "active"
	case "activate", "lookup":
		return g.State == "active"
	case "cancel":
		return g.State == "revoked"
	}
	return false
}
