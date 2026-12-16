package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"halocta/internal/model"
	"sort"
	"strings"
	"time"
)

// How the management node learns whether a site's authentication is
// actually being served, and how its identity sources are doing: the
// agent asks each of the node's protocol services every so often, and
// repeats the answer in its heartbeat (docs/design-distributed.md,
// section 6.6). An agent that reports and a service that does not is
// news too.

const (
	serviceHealthEvery = 10 * time.Second
	serviceAskTimeout  = 3 * time.Second
)

// sourceHealth is how one identity source is doing, as the service tells it.
type sourceHealth struct {
	Name     string    `json:"name"`
	State    string    `json:"state"` // ok | down | probing | unknown
	Failures int       `json:"consecutive_failures"`
	LastOK   time.Time `json:"last_success"`
}

// serviceAnswer is what a protocol service says about itself. Service and
// Node are how the agent knows the answer is its own service's: another
// daemon's diagnostics may sit on the same port.
type serviceAnswer struct {
	Portal            *model.PortalRuntime                     `json:"portal,omitempty"`
	AccountingForward map[string]model.AccountingForwardStatus `json:"accounting_forward,omitempty"`
	MFAVersion        int64                                    `json:"mfa_version"`
	Service           string                                   `json:"service"`
	Node              string                                   `json:"node"`
	Sources           []sourceHealth                           `json:"identity_sources"`
}

// serviceStatus is a service as the heartbeat reports it.
type dhcpHAHealth struct {
	Role          string `json:"role"`
	State         string `json:"state"`
	PeerState     string `json:"peer_state"`
	PeerReachable bool   `json:"peer_reachable"`
}

type serviceStatus struct {
	Portal            *model.PortalRuntime                     `json:"portal,omitempty"`
	SubnetOptions     bool                                     `json:"subnet_options,omitempty"`
	HA                *dhcpHAHealth                            `json:"ha,omitempty"`
	State             string                                   `json:"state,omitempty"`
	Revision          int64                                    `json:"revision,omitempty"`
	DesiredRevision   int64                                    `json:"desired_revision,omitempty"`
	Networks          int                                      `json:"networks,omitempty"`
	Error             string                                   `json:"error,omitempty"`
	AccountingForward map[string]model.AccountingForwardStatus `json:"accounting_forward,omitempty"`
	MFAVersion        int64                                    `json:"mfa_version,omitempty"`
	Reporting         bool                                     `json:"reporting"` // it answered the last time it was asked
	ReportedSAgo      int64                                    `json:"reported_s_ago"`
	Sources           []sourceHealth                           `json:"sources,omitempty"`
}

// serviceReport is a service's last answer, and when it was asked.
type serviceReport struct {
	at     time.Time
	ok     bool
	answer serviceAnswer
}

// runServiceHealth asks the node's protocol services how they are doing,
// until ctx is done.
func (a *agent) runServiceHealth(ctx context.Context) {
	t := time.NewTicker(serviceHealthEvery)
	defer t.Stop()
	for {
		a.askServices(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// askServices asks once. A service that does not answer is recorded as
// such.
func (a *agent) askServices(ctx context.Context) {
	before := a.healthSignature()
	asked := map[string]bool{}
	for _, name := range a.nodeServices() {
		srv, known := protocolServices[name]
		if !known || srv.stats == nil {
			continue
		}
		asked[name] = true
		rep := &serviceReport{at: a.now()}
		if ctx.Err() == nil {
			rep.ok = a.askService(ctx, name, srv.stats(a), &rep.answer)
		}
		if !rep.ok {
			rep.answer.Portal = nil
		}
		// A service of two processes answers from the one that decides,
		// but it is the other that serves the devices: with FreeRADIUS
		// down, the sidecar's answer says nothing about the devices being
		// served.
		if !a.engineAnswers(name) {
			rep.ok = false
		}
		a.mu.Lock()
		a.reports[name] = rep
		a.mu.Unlock()
	}
	// A service the node no longer runs is no longer reported.
	a.mu.Lock()
	for name := range a.reports {
		if !asked[name] {
			delete(a.reports, name)
		}
	}
	a.mu.Unlock()
	// That a service stopped or started answering, or a source went down
	// or came back, is news: the management node raises its alert from
	// the heartbeat, which must not wait half a minute to tell it.
	if after := a.healthSignature(); before != after {
		go a.report(ctx)
	}
}

// healthSignature sums up what the services last said, to tell a change.
func (a *agent) healthSignature() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	names := make([]string, 0, len(a.reports))
	for name := range a.reports {
		names = append(names, name)
	}
	sort.Strings(names)
	var sig strings.Builder
	for _, name := range names {
		rep := a.reports[name]
		fmt.Fprintf(&sig, "%s:%v", name, rep.ok)
		for _, src := range rep.answer.Sources {
			fmt.Fprintf(&sig, " %s=%s", src.Name, src.State)
		}
		sig.WriteString("\n")
	}
	return sig.String()
}

// askService reads a service's answer into out, and says whether it got
// one from that service of this node.
func (a *agent) askService(ctx context.Context, service, url string, out *serviceAnswer) bool {
	a.mu.Lock()
	node := a.state.NodeID
	a.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, serviceAskTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return false
	}
	if json.Unmarshal(body, out) != nil {
		return false
	}
	return out.Service == service && out.Node == node
}
