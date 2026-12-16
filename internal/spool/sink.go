package spool

import (
	"context"
	"encoding/json"

	"halocta/internal/acct"
	"halocta/internal/model"
)

// The kinds of event a site node keeps on its local queue. Each kind is a
// queue of its own, held by the one process that writes it — so the RADIUS
// service, a process of its own beside the TACACS+ one, has kinds of its
// own and does not share theirs. These names are also what the management
// node files them under (store.NodeKinds).
const (
	KindAcct        = "acct"         // TACACS+ accounting
	KindAuthn       = "authn"        // TACACS+ authentication
	KindAuthz       = "authz"        // TACACS+ authorization
	KindRadiusAuthz = "authz-radius" // RADIUS authorization
	KindRadiusAcct  = "acct-radius"  // RADIUS accounting
	KindRadiusAuthn = "authn-radius" // RADIUS authentication
)

// The sinks that put a protocol service's events on the local queue. They
// satisfy what acct.Writer sends to, so a service switches from writing
// the database directly to spooling by changing its sink alone.
type acctSink struct{ spool *Spool }
type authnSink struct{ spool *Spool }
type authzSink struct{ spool *Spool }
type radiusAcctSink struct{ spool *Spool }

// NewAcctSink, NewAuthnSink and NewAuthzSink spool TACACS+ accounting,
// authentication and authorization events; NewRadiusAcctSink and
// NewRadiusAuthnSink spool the RADIUS ones.
func NewAcctSink(s *Spool) acct.Sink[model.AcctEvent]             { return acctSink{s} }
func NewAuthnSink(s *Spool) acct.Sink[model.AuthEvent]            { return authnSink{s} }
func NewAuthzSink(s *Spool) acct.Sink[model.AuthzEvent]           { return authzSink{s} }
func NewRadiusAcctSink(s *Spool) acct.Sink[model.RadiusAcctEvent] { return radiusAcctSink{s} }

// NewRadiusAuthnSink spools RADIUS authentication events. RADIUS has no
// authorization step of its own — the policy decision is made with the
// authentication — so its logins go to the authentication queue of the
// RADIUS service.
func NewRadiusAuthnSink(s *Spool) acct.Sink[model.AuthEvent] { return authnSink{s} }

func write(s *Spool, events []any) error {
	raw := make([]json.RawMessage, len(events))
	for i, ev := range events {
		b, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		raw[i] = b
	}
	_, _, err := s.Append(raw)
	return err
}

func (a acctSink) Write(_ context.Context, batch []model.AcctEvent) error {
	events := make([]any, len(batch))
	for i := range batch {
		events[i] = batch[i]
	}
	return write(a.spool, events)
}

func (a authnSink) Write(_ context.Context, batch []model.AuthEvent) error {
	events := make([]any, len(batch))
	for i := range batch {
		events[i] = batch[i]
	}
	return write(a.spool, events)
}

func (a authzSink) Write(_ context.Context, batch []model.AuthzEvent) error {
	events := make([]any, len(batch))
	for i := range batch {
		events[i] = batch[i]
	}
	return write(a.spool, events)
}

func (a radiusAcctSink) Write(_ context.Context, batch []model.RadiusAcctEvent) error {
	events := make([]any, len(batch))
	for i := range batch {
		events[i] = batch[i]
	}
	return write(a.spool, events)
}
