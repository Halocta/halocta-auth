package main

import (
	"context"
	"log/slog"

	"halocta/internal/acct"
	"halocta/internal/model"
	"halocta/internal/sitenode"
	"halocta/internal/snapshot"
	"halocta/internal/spool"
)

// What makes tacacsd a site node (docs/design-distributed.md) is in
// internal/sitenode, which the RADIUS service shares: the daemon reads its
// configuration from the snapshot the node agent keeps on this machine, and
// records its events on the local queue for the agent to forward.

// startSpoolWriters opens tacacsd's three local queues and starts the
// writers that drain events into them. The writers are durable: an event is
// on the local disk before the device is answered, so a crash cannot lose
// what was already answered.
func startSpoolWriters(ctx context.Context, dir, node string, mgr *snapshot.Manager, logger *slog.Logger) (
	acctWriter *acct.Writer[model.AcctEvent], authzWriter *acct.Writer[model.AuthzEvent], authWriter *acct.Writer[model.AuthEvent]) {
	open := func(kind string) *spool.Spool { return sitenode.OpenQueue(ctx, dir, kind, logger) }
	acctWriter = sitenode.DurableWriter(ctx, spool.NewAcctSink(open(spool.KindAcct)), node,
		func(e model.AcctEvent) model.AcctEvent { e.Node = node; return e }, logger)
	authzWriter = sitenode.DurableWriter(ctx, spool.NewAuthzSink(open(spool.KindAuthz)), node,
		func(e model.AuthzEvent) model.AuthzEvent { e.Node = node; return e }, logger)
	authWriter = sitenode.DurableWriter(ctx, sitenode.AuthSink(open(spool.KindAuthn),
		func(batch []model.AuthEvent) { mirrorAuth(mgr, batch) }), node,
		func(e model.AuthEvent) model.AuthEvent { e.Node = node; return e }, logger)
	return acctWriter, authzWriter, authWriter
}
