package main

import (
	"context"
	"fmt"
	"log/slog"

	"halocta/internal/acct"
	"halocta/internal/model"
	"halocta/internal/sitenode"
	"halocta/internal/snapshot"
	"halocta/internal/spool"
)

// What makes the auth-sidecar the RADIUS service of a site node
// (docs/design-distributed.md) is in internal/sitenode, which tacacsd
// shares: it reads its configuration from the snapshot the node agent keeps
// on this machine, and records its events on the local queue for the agent
// to forward.

// startSpoolWriters opens the RADIUS service's local queues and starts
// the writers that drain events into them. The writers are durable: an
// event is on the local disk before the device is answered, so a crash
// cannot lose what was already answered. Each protocol service owns its queues.
func startSpoolWriters(ctx context.Context, dir, node string, mgr *snapshot.Manager, logger *slog.Logger) (
	acctWriter *acct.Writer[model.RadiusAcctEvent], authWriter *acct.Writer[model.AuthEvent], authzWriter *acct.Writer[model.AuthzEvent]) {
	open := func(kind string) *spool.Spool { return sitenode.OpenQueue(ctx, dir, kind, logger) }
	acctWriter = sitenode.DurableWriter(ctx, spool.NewRadiusAcctSink(open(spool.KindRadiusAcct)), node,
		func(e model.RadiusAcctEvent) model.RadiusAcctEvent { e.Node = node; return e }, logger)
	authWriter = sitenode.DurableWriter(ctx, sitenode.AuthSink(open(spool.KindRadiusAuthn),
		func(batch []model.AuthEvent) { mirrorAuth(mgr, batch) }), node,
		func(e model.AuthEvent) model.AuthEvent { e.Node = node; return e }, logger)
	authzWriter = sitenode.DurableWriter(ctx, spool.NewAuthzSink(open(spool.KindRadiusAuthz)), node,
		func(e model.AuthzEvent) model.AuthzEvent { e.Node = node; return e }, logger)
	return acctWriter, authWriter, authzWriter
}

// mirrorAuth sends authentication events to the configured syslog
// collectors, best effort: a site keeps its own security monitoring even
// while cut off from the management node.
func mirrorAuth(mgr *snapshot.Manager, batch []model.AuthEvent) {
	fwd := mgr.Get().Syslog
	if fwd == nil {
		return
	}
	for _, e := range batch {
		sev := "notice"
		if e.Result != "success" {
			sev = "warning"
		}
		fwd.Forward(sev, "halocta-radius",
			fmt.Sprintf("auth protocol=radius user=%s nas=%s method=%s result=%s reason=%s",
				e.Username, e.NASIP, e.Method, e.Result, e.Reason))
	}
}
