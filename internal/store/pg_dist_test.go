package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/spool"
)

// nodeAuthn builds one forwarded authentication event.
func nodeAuthn(seq int64, user string) NodeEvent {
	raw, _ := json.Marshal(model.AuthEvent{
		Time: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC), Protocol: "tacacs",
		Username: user, Method: "ascii", Result: "success", Source: "corp-ldap",
	})
	return NodeEvent{Seq: seq, Event: raw}
}

// TestPGNodeEvents: the events a site node forwards are filed once,
// however often the batch is resent; a batch with a gap is refused whole;
// and every one carries its node and site.
func TestPGNodeEvents(t *testing.T) {
	pg, ctx := distTestStore(t)

	if err := pg.UpsertSite(ctx, Site{Name: "site-a", Description: "Shanghai"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateNode(ctx, Node{ID: "n1", Name: "tacacs-1", Site: "site-a", Services: []string{"tacacs"}},
		"enroll-hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		events, err := pg.LookupAuthLog(ctx, AuthLogFilter{Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(events)
	}
	batch := func(events ...NodeEvent) (int64, error) {
		return pg.IngestNodeEvents(ctx, "n1", "site-a", "authn", events)
	}

	if acked, err := batch(nodeAuthn(1, "a"), nodeAuthn(2, "b"), nodeAuthn(3, "c")); err != nil || acked != 3 {
		t.Fatalf("first batch: acked = %d err = %v, want 3", acked, err)
	}
	// The acknowledgement was lost and the node sends the same batch again.
	if acked, err := batch(nodeAuthn(1, "a"), nodeAuthn(2, "b"), nodeAuthn(3, "c")); err != nil || acked != 3 {
		t.Fatalf("resent batch: acked = %d err = %v, want 3", acked, err)
	}
	if n := count(); n != 3 {
		t.Fatalf("a resent batch was filed twice: %d rows, want 3", n)
	}
	// Partly new: the first three are known, 4 and 5 are new.
	if acked, err := batch(nodeAuthn(3, "c"), nodeAuthn(4, "d"), nodeAuthn(5, "e")); err != nil || acked != 5 {
		t.Fatalf("partly new batch: acked = %d err = %v, want 5", acked, err)
	}
	// A gap is refused whole: nothing from the batch is filed, and the
	// answer names what is acknowledged — the node reports the gap with
	// it, so it must not read as "nothing was received".
	if acked, err := batch(nodeAuthn(7, "g"), nodeAuthn(8, "h")); !errors.Is(err, ErrEventGap) || acked != 5 {
		t.Fatalf("gap = %v acked = %d, want ErrEventGap with acked 5", err, acked)
	}
	// So is a batch that runs backwards.
	if _, err := batch(nodeAuthn(7, "g"), nodeAuthn(6, "f")); !errors.Is(err, ErrEventGap) {
		t.Fatalf("backwards = %v, want ErrEventGap", err)
	}
	if n := count(); n != 5 {
		t.Fatalf("a refused batch left rows behind: %d, want 5", n)
	}
	if acked, err := batch(nodeAuthn(6, "f"), nodeAuthn(7, "g")); err != nil || acked != 7 {
		t.Fatalf("after the gap is filled: acked = %d err = %v, want 7", acked, err)
	}
	// Every row names its node and site, and the site filters.
	events, err := pg.LookupAuthLog(ctx, AuthLogFilter{Site: "site-a", Limit: 100})
	if err != nil || len(events) != 7 {
		t.Fatalf("by site = %d err = %v, want 7", len(events), err)
	}
	if events[0].Node != "n1" || events[0].Site != "site-a" {
		t.Errorf("event = node %q site %q, want n1 / site-a", events[0].Node, events[0].Site)
	}
	// And by which identity source the user was let in.
	if events[0].Source != "corp-ldap" {
		t.Errorf("event's source = %q, want corp-ldap", events[0].Source)
	}
	if other, err := pg.LookupAuthLog(ctx, AuthLogFilter{Site: "site-b", Limit: 100}); err != nil || len(other) != 0 {
		t.Errorf("another site sees %d rows err = %v, want 0", len(other), err)
	}

	// A node that was cut off for long forwards old events when it
	// returns, and one whose clock runs ahead forwards future ones: the
	// default partitions take both.
	for i, at := range []time.Time{
		time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2031, 7, 1, 0, 0, 0, 0, time.UTC),
	} {
		raw, _ := json.Marshal(model.AuthEvent{Time: at, Protocol: "tacacs", Username: "x", Result: "success"})
		if _, err := batch(NodeEvent{Seq: int64(8 + i), Event: raw}); err != nil {
			t.Errorf("event dated %s: %v", at.Format("2006-01"), err)
		}
	}

	// An administrator's resync: the node lost its authorization event 2,
	// so from 3 on is taken as it comes, and nothing after is lost.
	raw, _ := json.Marshal(model.AuthzEvent{Time: time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC), Protocol: "tacacs", Username: "a"})
	authz := func(events ...NodeEvent) (int64, error) {
		return pg.IngestNodeEvents(ctx, "n1", "site-a", "authz", events)
	}
	if acked, err := authz(NodeEvent{Seq: 1, Event: raw}); err != nil || acked != 1 {
		t.Fatalf("authz first: acked = %d err = %v, want 1", acked, err)
	}
	if acked, err := authz(NodeEvent{Seq: 3, Event: raw}, NodeEvent{Seq: 4, Event: raw}); !errors.Is(err, ErrEventGap) || acked != 1 {
		t.Fatalf("authz gap = %v acked = %d, want ErrEventGap with acked 1", err, acked)
	}
	if err := pg.ResyncNodeEvents(ctx, "n1", "authz", 3); err != nil {
		t.Fatal(err)
	}
	if acked, err := authz(NodeEvent{Seq: 3, Event: raw}, NodeEvent{Seq: 4, Event: raw}); err != nil || acked != 4 {
		t.Fatalf("authz after the resync: acked = %d err = %v, want 4", acked, err)
	}
	if acked, err := authz(NodeEvent{Seq: 4, Event: raw}, NodeEvent{Seq: 5, Event: raw}); err != nil || acked != 5 {
		t.Fatalf("authz resend: acked = %d err = %v, want 5", acked, err)
	}
	// The other kind goes on from where it was: the resync touched authz only.
	if acked, err := batch(nodeAuthn(10, "y")); err != nil || acked != 10 {
		t.Fatalf("authn after the authz resync: acked = %d err = %v, want 10", acked, err)
	}

	// An engine that writes to the database directly belongs to no site:
	// SiteNone selects its events, and a site's name selects only its own.
	if err := pg.WriteAuthLog(ctx, []model.AuthEvent{{
		Time: time.Date(2026, 11, 24, 13, 0, 0, 0, time.UTC), Protocol: "tacacs", Username: "direct", Result: "success",
	}}); err != nil {
		t.Fatal(err)
	}
	if events, err := pg.LookupAuthLog(ctx, AuthLogFilter{Site: SiteNone, Limit: 100}); err != nil || len(events) != 1 || events[0].Username != "direct" {
		t.Errorf("events of no site = %d err = %v, want the direct one", len(events), err)
	}
	if events, err := pg.LookupAuthLog(ctx, AuthLogFilter{Site: "site-a", Limit: 100}); err != nil || len(events) != 10 {
		t.Errorf("site-a = %d err = %v, want 10", len(events), err)
	}
}

// TestPGNodeCredentials: an enrollment token enrolls once; the node token
// then identifies the node until it is revoked.
func TestPGNodeCredentials(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.UpsertSite(ctx, Site{Name: "hq"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateNode(ctx, Node{ID: "n9", Site: "hq"}, "enroll-9", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Another site, to be sure a cascade takes its nodes with it.
	if err := pg.UpsertSite(ctx, Site{Name: "branch"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateNode(ctx, Node{ID: "n10", Site: "branch"}, "enroll-10", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}

	if n, err := pg.NodeByEnroll(ctx, "enroll-9"); err != nil || n.ID != "n9" {
		t.Fatalf("by enrollment = %+v err = %v", n, err)
	}
	if err := pg.EnrollNode(ctx, "n9", "enroll-9", "token-9", []string{"tacacs"}, "1.0.0"); err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if _, err := pg.NodeByEnroll(ctx, "enroll-9"); err != ErrNotFound {
		t.Errorf("the enrollment token still works after use: %v, want ErrNotFound", err)
	}
	if err := pg.EnrollNode(ctx, "n9", "enroll-9", "token-again", nil, "1.0.0"); err != ErrNotFound {
		t.Errorf("enrolling twice = %v, want ErrNotFound", err)
	}
	n, err := pg.NodeByToken(ctx, "token-9")
	if err != nil || n.Site != "hq" || len(n.Services) != 1 {
		t.Fatalf("by token = %+v err = %v", n, err)
	}
	if _, err := pg.NodeByToken(ctx, "token-unknown"); err != ErrNotFound {
		t.Errorf("unknown token = %v, want ErrNotFound", err)
	}
	// A heartbeat is not a configuration change.
	before, _ := pg.ConfigVersion(ctx)
	if err := pg.NodeHeartbeat(ctx, "n9", NodeStatus{ConfigVersion: before, SnapshotAge: 4}); err != nil {
		t.Fatal(err)
	}
	if after, _ := pg.ConfigVersion(ctx); after != before {
		t.Errorf("a heartbeat advanced the configuration version %d -> %d", before, after)
	}
	// Revoking closes the door.
	if err := pg.SetNodeDisabled(ctx, "n9", true); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.NodeByToken(ctx, "token-9"); err != ErrNotFound {
		t.Errorf("a revoked node still authenticates: %v, want ErrNotFound", err)
	}
	// Deleting a site takes its nodes with it.
	if err := pg.DeleteSite(ctx, "branch"); err != nil {
		t.Fatal(err)
	}
	nodes, err := pg.ListNodes(ctx)
	if err != nil || len(nodes) != 1 || nodes[0].ID != "n9" {
		t.Errorf("nodes after deleting a site = %+v err = %v, want only n9", nodes, err)
	}
}

// distTestStore opens the test database on an empty schema.
func distTestStore(t *testing.T) (*PG, context.Context) {
	t.Helper()
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skipf("set %s to run the PostgreSQL integration test", pgTestDSN)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)

	pg, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { pg.Close() })
	applySchema(t, ctx, pg)
	return pg, ctx
}

// TestPGNodeAgain: a node deleted and registered again under the same id
// starts its numbering over, as a new one does. What it sends first must
// be taken: the acknowledged numbers of the node before it are gone with
// it, or every event up to them is dropped as one already received.
func TestPGNodeAgain(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.UpsertSite(ctx, Site{Name: "site-r"}); err != nil {
		t.Fatal(err)
	}
	const id = "n-again"
	for round := 1; round <= 2; round++ {
		if round > 1 {
			if err := pg.DeleteNode(ctx, id); err != nil {
				t.Fatal(err)
			}
		}
		if err := pg.CreateNode(ctx, Node{ID: id, Site: "site-r"}, "hash", time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		acked, err := pg.IngestNodeEvents(ctx, id, "site-r", "authn", []NodeEvent{nodeAuthn(1, "first"), nodeAuthn(2, "second")})
		if err != nil || acked != 2 {
			t.Fatalf("round %d: the node's first events: acked = %d err = %v, want 2 — they were taken for ones already received", round, acked, err)
		}
	}
	if events, err := pg.LookupAuthLog(ctx, AuthLogFilter{Site: "site-r", Limit: 10}); err != nil || len(events) != 4 {
		t.Errorf("events of both rounds = %d err = %v, want 4", len(events), err)
	}
	// A site takes its nodes — and their progress — with it; what is gone
	// no longer delivers.
	if err := pg.DeleteSite(ctx, "site-r"); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.IngestNodeEvents(ctx, id, "site-r", "authn", []NodeEvent{nodeAuthn(1, "late")}); err != ErrNotFound {
		t.Errorf("events of a node that is gone = %v, want ErrNotFound", err)
	}
	if err := pg.ResyncNodeEvents(ctx, "no-such-node", "authn", 5); err != ErrNotFound {
		t.Errorf("resync of a node that does not exist = %v, want ErrNotFound", err)
	}
}

// TestPGSites: a site is the same shape on the wire whoever asks; saving
// it again without settings keeps the ones it has; and deleting it counts
// as the configuration change it is.
func TestPGSites(t *testing.T) {
	pg, ctx := distTestStore(t)
	// compact reads a site's settings as PostgreSQL gives them (jsonb lays
	// JSON out its own way).
	compact := func(raw json.RawMessage) string {
		var buf bytes.Buffer
		if err := json.Compact(&buf, raw); err != nil {
			t.Fatalf("settings are not JSON: %v", err)
		}
		return buf.String()
	}
	site := func(name string) Site {
		sites, err := pg.ListSites(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range sites {
			if s.Name == name {
				return s
			}
		}
		t.Fatalf("site %s is not listed", name)
		return Site{}
	}
	if err := pg.UpsertIdentitySource(ctx, model.IdentitySource{Name: "ad-primary", Type: "ad", URL: "ldap://localhost"}); err != nil {
		t.Fatal(err)
	}
	const chain = `{"identity":{"chain":["ad-primary"]}}`

	if err := pg.UpsertSite(ctx, Site{Name: "site-s", Description: "first"}); err != nil {
		t.Fatal(err)
	}
	if compact(site("site-s").Settings) != "{}" {
		t.Errorf("a site without settings = %s, want {}", site("site-s").Settings)
	}
	// A site's settings are its own (its identity-source chain, later).
	if err := pg.UpsertSite(ctx, Site{Name: "site-s", Description: "first",
		Settings: json.RawMessage(chain)}); err != nil {
		t.Fatal(err)
	}
	// The description is edited, and the settings sent with a save are the
	// ones the site has afterwards — including none: what a save leaves
	// out is decided above the store (internal/adminapi merges them).
	if err := pg.UpsertSite(ctx, Site{Name: "site-s", Description: "second",
		Settings: json.RawMessage(`{"identity":{"chain":["ad-primary"]},"budget_ms":7}`)}); err != nil {
		t.Fatal(err)
	}
	s := site("site-s")
	if s.Description != "second" || compact(s.Settings) != `{"identity":{"chain":["ad-primary"]},"budget_ms":7}` {
		t.Errorf("after a save: %+v", s)
	}
	wire, _ := json.Marshal(s)
	if string(wire) != `{"name":"site-s","description":"second","settings":{"identity":{"chain":["ad-primary"]},"budget_ms":7}}` {
		t.Errorf("a site on the wire = %s", wire)
	}
	if err := pg.UpsertSite(ctx, Site{Name: "site-s", Description: "second"}); err != nil {
		t.Fatal(err)
	}
	if compact(site("site-s").Settings) != "{}" {
		t.Errorf("after a save with no settings = %s, want {}", site("site-s").Settings)
	}

	before, _ := pg.ConfigVersion(ctx)
	if err := pg.DeleteSite(ctx, "site-s"); err != nil {
		t.Fatal(err)
	}
	if after, _ := pg.ConfigVersion(ctx); after != before+1 {
		t.Errorf("deleting a site moved the configuration version %d -> %d, want +1", before, after)
	}
	if err := pg.DeleteSite(ctx, "site-s"); err != ErrNotFound {
		t.Errorf("deleting twice = %v, want ErrNotFound", err)
	}
	if sites, _ := pg.ListSites(ctx); len(sites) != 1 || !sites[0].Global || sites[0].Name != "global" {
		t.Errorf("the deleted site is still listed: %+v", sites)
	}
}

// TestPGNodeRadiusEvents: the RADIUS service's two kinds — its
// authentications and its accounting — are filed under the node and the
// site they came from, once however often they are resent; and each kind
// is numbered apart from the others.
func TestPGNodeRadiusEvents(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.UpsertSite(ctx, Site{Name: "site-r"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateNode(ctx, Node{ID: "radius-1", Site: "site-r", Services: []string{"radius"}}, "hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 26, 4, 0, 0, 0, time.UTC)
	radiusAcct := func(seq int64, later time.Duration) NodeEvent {
		raw, _ := json.Marshal(model.RadiusAcctEvent{
			Time: at.Add(later), NASIP: "10.1.2.3", Username: "alice", SessionID: "rad-1",
			Status: "stop", FramedIP: "192.0.2.9", SessionTime: 3600, InputOctets: 204800,
		})
		return NodeEvent{Seq: seq, Event: raw}
	}
	radiusAuthn := func(seq int64, user, result string) NodeEvent {
		raw, _ := json.Marshal(model.AuthEvent{
			Time: at, Protocol: "radius", Username: user, NASIP: "10.1.2.3", Method: "mschapv2", Result: result, Source: "local",
		})
		return NodeEvent{Seq: seq, Event: raw}
	}

	// Accounting: a session's end as the device reported it.
	ingest := func(kind string, events ...NodeEvent) (int64, error) {
		return pg.IngestNodeEvents(ctx, "radius-1", "site-r", kind, events)
	}
	if acked, err := ingest(spool.KindRadiusAcct, radiusAcct(1, 0), radiusAcct(2, time.Minute)); err != nil || acked != 2 {
		t.Fatalf("radius acct: acked = %d err = %v, want 2", acked, err)
	}
	if acked, err := ingest(spool.KindRadiusAcct, radiusAcct(1, 0), radiusAcct(2, time.Minute)); err != nil || acked != 2 {
		t.Fatalf("radius acct resent: acked = %d err = %v, want 2", acked, err)
	}
	events, err := pg.LookupAcctRadius(ctx, AcctFilter{Site: "site-r", Limit: 10})
	if err != nil || len(events) != 2 {
		t.Fatalf("radius acct by site = %d err = %v, want 2", len(events), err)
	}
	if e := events[0]; e.Node != "radius-1" || e.Site != "site-r" || e.Username != "alice" || e.SessionID != "rad-1" || e.SessionTime != 3600 {
		t.Errorf("newest record = node %q site %q user %q session %q time %d, want radius-1 / site-r / alice / rad-1 / 3600",
			e.Node, e.Site, e.Username, e.SessionID, e.SessionTime)
	}
	if ends, err := pg.LookupAcctRadius(ctx, AcctFilter{Event: "session-end", Site: "site-r", Limit: 10}); err != nil || len(ends) != 2 {
		t.Errorf("session ends = %d err = %v, want 2", len(ends), err)
	}
	if other, err := pg.LookupAcctRadius(ctx, AcctFilter{Site: "site-s", Limit: 10}); err != nil || len(other) != 0 {
		t.Errorf("another site sees %d records err = %v, want 0", len(other), err)
	}
	// An engine that writes straight to the database belongs to no site.
	if err := pg.WriteAcctRadius(ctx, []model.RadiusAcctEvent{{
		Time: at, Node: "management", NASIP: "10.9.9.9", Username: "direct", SessionID: "direct-1", Status: "start",
	}}); err != nil {
		t.Fatal(err)
	}
	if own, err := pg.LookupAcctRadius(ctx, AcctFilter{Site: SiteNone, Limit: 10}); err != nil || len(own) != 1 || own[0].Username != "direct" {
		t.Errorf("records of no site = %d err = %v, want the one written directly", len(own), err)
	}

	// Authentication: each with the method, the outcome and the source.
	if acked, err := ingest(spool.KindRadiusAuthn, radiusAuthn(1, "alice", "success"), radiusAuthn(2, "mallory", "invalid")); err != nil || acked != 2 {
		t.Fatalf("radius authn: acked = %d err = %v, want 2", acked, err)
	}
	log, err := pg.LookupAuthLog(ctx, AuthLogFilter{Protocol: "radius", Site: "site-r", Limit: 10})
	if err != nil || len(log) != 2 {
		t.Fatalf("radius authn by site = %d err = %v, want 2", len(log), err)
	}
	for _, e := range log {
		if e.Node != "radius-1" || e.Site != "site-r" || e.Source != "local" {
			t.Errorf("record = node %q site %q source %q, want radius-1 / site-r / local", e.Node, e.Site, e.Source)
		}
	}

	decision, _ := json.Marshal(model.AuthzEvent{Time: at, Username: "alice", Policy: "wired", Result: "permit", Kind: "network", Detail: `{"attributes":{"Filter-Id":["lab"]}}`})
	for range 2 {
		if ack, err := ingest(spool.KindRadiusAuthz, NodeEvent{Seq: 1, Event: decision}); err != nil || ack != 1 {
			t.Fatalf("radius authz replay %d: %v", ack, err)
		}
	}
	grants, err := pg.LookupAuthzLog(ctx, AuthzLogFilter{Protocol: "radius", Site: "site-r", Q: "wired", Limit: 10})
	if err != nil || len(grants) != 1 || grants[0].Node != "radius-1" || grants[0].Detail != `{"attributes":{"Filter-Id":["lab"]}}` {
		t.Fatalf("radius decisions %+v: %v", grants, err)
	}
	if grants, err = pg.LookupAuthzLog(ctx, AuthzLogFilter{Protocol: "tacacs", Site: "site-r", Limit: 10}); err != nil || len(grants) != 0 {
		t.Fatal("protocol isolation", grants, err)
	}

	// The kinds are numbered apart: this one is still at 2, where the
	// TACACS+ kinds of another node being at other numbers changes nothing.
	if acked, err := ingest(spool.KindRadiusAuthn, radiusAuthn(4, "alice", "success")); !errors.Is(err, ErrEventGap) || acked != 2 {
		t.Errorf("gap in radius authn = %v acked = %d, want ErrEventGap with acked 2", err, acked)
	}
	if acked, err := ingest(spool.KindRadiusAuthn, radiusAuthn(3, "alice", "success"), radiusAuthn(4, "alice", "success")); err != nil || acked != 4 {
		t.Errorf("radius authn after the gap is filled: acked = %d err = %v, want 4", acked, err)
	}
	for _, kind := range []string{spool.KindAcct, spool.KindAuthn, spool.KindAuthz, spool.KindRadiusAcct, spool.KindRadiusAuthn, spool.KindRadiusAuthz} {
		if !knownKind(kind) {
			t.Errorf("%q is not among NodeKinds", kind)
		}
	}
	if knownKind("radius") {
		t.Errorf(`"radius" reads as a kind: the RADIUS service has a kind for each of its two logs`)
	}
}

func knownKind(kind string) bool {
	for _, k := range NodeKinds {
		if k == kind {
			return true
		}
	}
	return false
}

func TestPGSitePortalAppLifetime(t *testing.T) {
	pg, ctx := distTestStore(t)
	site := Site{Name: "office"}
	if err := pg.UpsertSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	app := model.PortalApp{Organization: "wwCompany", ClientID: "100003", Secret: "first"}
	if err := pg.SavePortalApp(ctx, site.Name, "wecom", app); err != nil {
		t.Fatal(err)
	}
	app.Secret = ""
	if err := pg.SavePortalApp(ctx, site.Name, "wecom", app); err != nil {
		t.Fatal(err)
	}
	app.ClientID = "100004"
	if err := pg.SavePortalApp(ctx, site.Name, "wecom", app); !errors.Is(err, ErrPortalSecretRequired) {
		t.Fatal("new app accepted previous secret", err)
	}
	apps, err := pg.PortalApps(ctx, site.Name)
	if err != nil || apps["wecom"].Secret != "first" || apps["wecom"].ClientID != "100003" {
		t.Fatal("saved app changed", err)
	}
	if err := pg.DeleteSite(ctx, site.Name); err != nil {
		t.Fatal(err)
	}
	if err := pg.UpsertSite(ctx, site); err != nil {
		t.Fatal(err)
	}
	apps, err = pg.PortalApps(ctx, site.Name)
	if err != nil || len(apps) != 0 {
		t.Fatal("site recreation restored credentials", err)
	}
}

func TestPGOnlineRadiusEndpoint(t *testing.T) {
	pg, ctx := distTestStore(t)
	if err := pg.UpsertSite(ctx, Site{Name: "branch"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateNode(ctx, Node{ID: "radius-node", Site: "branch", Services: []string{"radius"}}, "hash", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	send := func(seq int64, status string, ep *model.RadiusEndpointInfo) {
		t.Helper()
		data, err := json.Marshal(model.RadiusAcctEvent{Time: now.Add(time.Duration(seq) * time.Second), Status: status, NASIP: "192.0.2.1", SessionID: "wireless", Username: "alice", Endpoint: ep})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = pg.IngestNodeEvents(ctx, "radius-node", "branch", spool.KindRadiusAcct, []NodeEvent{{Seq: seq, Event: data}}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(mac, kind, source string) {
		t.Helper()
		rows, err := pg.RadiusSiteSessions(ctx)
		if err != nil || len(rows) != 1 {
			t.Fatalf("sessions %v, %v", rows, err)
		}
		e := rows[0].Endpoint
		if e == nil || e.MAC != mac || e.Type != kind || e.TypeSource != source {
			t.Fatalf("endpoint %+v, want %s %s %s", e, mac, kind, source)
		}
	}
	const mac = "02:00:00:00:00:01"
	send(1, "start", &model.RadiusEndpointInfo{MAC: mac, Observation: "accounting"})
	send(2, "update", nil)
	check(mac, "", "")
	if err := pg.UpsertEndpoint(ctx, model.Endpoint{MAC: mac, DeviceType: "Mac"}); err != nil {
		t.Fatal(err)
	}
	check(mac, "Mac", "inventory")
	send(3, "update", &model.RadiusEndpointInfo{MAC: "02:00:00:00:00:02", Type: "phone", TypeSource: "nas", Observation: "accounting"})
	check("02:00:00:00:00:02", "phone", "nas")
	send(4, "stop", nil)
	send(5, "start", nil)
	rows, err := pg.RadiusSiteSessions(ctx)
	if err != nil || len(rows) != 1 || rows[0].Endpoint != nil {
		t.Fatalf("new session retained a prior endpoint: %+v, %v", rows, err)
	}
	send(6, "stop", nil)
	send(7, "start", &model.RadiusEndpointInfo{AccessType: "vpn-ssl", AccessEvidence: "Acct-Session-Id"})
	send(8, "update", &model.RadiusEndpointInfo{PortType: "Virtual"})
	rows, err = pg.RadiusSiteSessions(ctx)
	if err != nil || len(rows) != 1 || rows[0].Endpoint == nil || rows[0].Endpoint.AccessType != "vpn-ssl" || rows[0].Endpoint.AccessEvidence != "Acct-Session-Id" {
		t.Fatalf("sparse update lost VPN evidence: %v, %v", rows, err)
	}
	send(9, "stop", nil)
	send(10, "start", &model.RadiusEndpointInfo{AccessType: "portal"})
	send(11, "update", &model.RadiusEndpointInfo{AccessType: "wireless", SSID: "Guest"})
	rows, err = pg.RadiusSiteSessions(ctx)
	if err != nil || len(rows) != 1 || rows[0].Endpoint == nil || rows[0].Endpoint.AccessType != "portal" || rows[0].Endpoint.SSID != "Guest" {
		t.Fatalf("portal start overwritten by its medium: %v, %v", rows, err)
	}
	send(12, "stop", nil)
	send(13, "start", &model.RadiusEndpointInfo{AccessType: "vpn", AccessPolicy: "Remote", AccessEvidence: "Acct-Session-Id"})
	send(14, "update", &model.RadiusEndpointInfo{AccessType: "wired", AccessEvidence: "NAS-Port-Type=Ethernet", PortType: "Ethernet"})
	rows, err = pg.RadiusSiteSessions(ctx)
	if err != nil || len(rows) != 1 || rows[0].Endpoint == nil || rows[0].Endpoint.AccessType != "vpn" || rows[0].Endpoint.AccessPolicy != "Remote" || rows[0].Endpoint.AccessEvidence != "Acct-Session-Id" || rows[0].Endpoint.PortType != "Ethernet" {
		t.Fatalf("update lost policy classification: %v, %v", rows, err)
	}
}
