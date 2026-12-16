package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
)

// radiusAcctRows is one row per event, for COPY. An event that names no site
// is filed under site — what a single node passes as "" and the ingest passes
// as the forwarding node's site.
func radiusAcctRows(site string, events []model.RadiusAcctEvent) [][]any {
	rows := make([][]any, len(events))
	for i, ev := range events {
		attrs, err := json.Marshal(ev.Attrs)
		if err != nil || ev.Attrs == nil {
			attrs = []byte("{}")
		}
		rows[i] = []any{
			ev.Time, ev.Node, ev.NASIP, ev.NASIdentifier, ev.Username,
			ev.SessionID, ev.Status, ev.FramedIP, ev.SessionTime,
			ev.InputOctets, ev.OutputOctets, attrs, orName(ev.Site, site), ev.Endpoint,
		}
	}
	return rows
}

// WriteAcctRadius batch-loads RADIUS accounting events with COPY into the
// partitioned acct_radius table.
func (p *PG) WriteAcctRadius(ctx context.Context, events []model.RadiusAcctEvent) error {
	return copyAcctRadius(ctx, p.pool, "", events)
}

// copyAcctRadius stores one batch of RADIUS accounting events, through a
// pool or a transaction.
func copyAcctRadius(ctx context.Context, c copier, site string, events []model.RadiusAcctEvent) error {
	if len(events) == 0 {
		return nil
	}
	if _, err := c.CopyFrom(ctx, pgx.Identifier{"acct_radius"},
		[]string{"ts", "node_id", "nas_ip", "nas_identifier", "username",
			"session_id", "status", "framed_ip", "session_time",
			"input_octets", "output_octets", "attrs", "site", "endpoint_info"},
		pgx.CopyFromRows(radiusAcctRows(site, events))); err != nil {
		return fmt.Errorf("store: radius acct copy: %w", err)
	}
	return nil
}
