package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
)

type grantFixture struct {
	pg    *PG
	ctx   context.Context
	grant model.PortalGrant
}

func testGrantStore(t *testing.T) grantFixture {
	t.Helper()
	pg, ctx := distTestStore(t)
	f := grantFixture{pg: pg, ctx: ctx}
	f.exec(t, `INSERT INTO sites(name) VALUES('east'),('west');
		INSERT INTO nodes(id,site,token_hash,services) VALUES
			('one','east','token-one','{radius}'),('two','east','token-two','{radius}'),
			('other','west','token-other','{radius}'),('limited','east','token-limited','{tacacs}');
		INSERT INTO endpoint_groups(name) VALUES('guests'),('permanent');
		INSERT INTO endpoints(mac,groups) VALUES('02:00:00:00:00:01','{permanent}');
		INSERT INTO users(username,groups,password_hash) VALUES ('alice','{employee}','test');
		INSERT INTO settings(section,value) VALUES('portal','{
			"gateway_enabled":true,
			"portals":[{"portal_path":"office","password":true,"login_groups":["employee"],"byod_group":"employee",
				"byod_minutes":5,"guest_registration":"self","registration_device_limit":1,"signup_minutes":15,
				"access_policy":"allow","device_access":{
					"password":{"endpoint_group":"guests","minutes":90,"remember_minutes":30},
					"byod":{"endpoint_group":"guests","minutes":90,"remember_minutes":30},
					"registration":{"endpoint_group":"guests","minutes":90,"remember_minutes":30},
					"signup":{"endpoint_group":"guests","minutes":90,"remember_minutes":0}}}]
			}') ON CONFLICT (section) DO UPDATE SET value=EXCLUDED.value`)
	v, err := pg.ConfigVersion(ctx)
	if err != nil || v < 1 {
		t.Fatalf("version %d: %v", v, err)
	}
	f.grant = model.PortalGrant{Portal: "office", Network: strings.Repeat("a", 64), MAC: "02:00:00:00:00:01", ID: strings.Repeat("b", 32),
		EndpointGroup: "guests", Flow: "password", Method: "password", Actor: "alice", Source: "local", Subject: "alice", Policy: "allow",
		Version: v, Minutes: 90, RememberMinutes: 30}
	return f
}

func (f grantFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.pg.pool.Exec(f.ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f grantFixture) send(id, action string, g model.PortalGrant) (model.PortalGrantResult, error) {
	node := Node{ID: id, Site: "east"}
	if id == "other" {
		node.Site = "west"
	}
	if action == "lookup" {
		g.ID = ""
	}
	return f.pg.PortalGrant(f.ctx, node, "token-"+id, model.PortalGrantRequest{Action: action, Grant: g})
}

func (f grantFixture) want(t *testing.T, id, action string, g model.PortalGrant, state string) model.PortalGrant {
	t.Helper()
	result, err := f.send(id, action, g)
	if err != nil || result.Allowed != (state != "") || (result.Grant != nil) != result.Allowed ||
		(result.Grant != nil && result.Grant.State != state) {
		t.Fatalf("%s %s: expected %q, got %+v err=%v", id, action, state, result, err)
	}
	if result.Grant != nil {
		return *result.Grant
	}
	return model.PortalGrant{}
}

func TestPGPortalGrantLifecycle(t *testing.T) {
	f := testGrantStore(t)
	g := f.grant
	g.State = "active"
	g.RememberUntil = time.Now().Add(time.Hour)
	r := f.want(t, "one", "reserve", g, "reserved")
	if r.ExpiresAt.Sub(r.CreatedAt) != 45*time.Second || !r.RememberUntil.IsZero() {
		t.Fatal("reservation was extended by the caller")
	}
	if !f.want(t, "one", "reserve", g, "reserved").ExpiresAt.Equal(r.ExpiresAt) {
		t.Fatal("reserve retry extended time")
	}
	f.want(t, "two", "reserve", g, "")
	f.want(t, "two", "check", g, "reserved")
	f.want(t, "one", "lookup", g, "")
	f.want(t, "two", "activate", g, "")
	f.want(t, "two", "cancel", g, "")
	bad := g
	bad.Minutes--
	f.want(t, "one", "reserve", bad, "")
	bad.ID = strings.Repeat("c", 32)
	f.want(t, "two", "reserve", bad, "")
	bad = g
	bad.Minutes, bad.RememberMinutes = 1000, 1000
	active := f.want(t, "one", "activate", bad, "active")
	if active.ExpiresAt.Sub(active.CreatedAt) != 90*time.Minute || active.RememberUntil.Sub(active.CreatedAt) != 30*time.Minute {
		t.Fatal("activation ignored the stored duration")
	}
	if !f.want(t, "one", "activate", g, "active").ExpiresAt.Equal(active.ExpiresAt) {
		t.Fatal("activate retry extended access")
	}
	f.want(t, "one", "cancel", g, "")
	f.want(t, "two", "lookup", g, "active")
	f.want(t, "two", "check", g, "active")
	f.want(t, "other", "lookup", g, "")
	f.want(t, "other", "check", g, "")
	for _, change := range []func(*model.PortalGrant){
		func(b *model.PortalGrant) { b.MAC = "02:00:00:00:00:02" },
		func(b *model.PortalGrant) { b.Network = strings.Repeat("d", 64) },
		func(b *model.PortalGrant) { b.Portal = "default" },
		func(b *model.PortalGrant) { b.Version++ },
	} {
		b := g
		change(&b)
		f.want(t, "two", "lookup", b, "")
		f.want(t, "two", "check", b, "")
	}
	// Reapply incremental SQL over live records without changing permissions.
	sql, err := os.ReadFile("../../deploy/management/portal-grants.sql")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(t, string(sql))
	f.want(t, "two", "lookup", g, "active")
	f.exec(t, `UPDATE site_portal_grants SET remember_until=now() - interval '1 second'`)
	f.want(t, "two", "lookup", g, "")
	f.want(t, "two", "check", g, "active")
	fresh := g
	fresh.ID = strings.Repeat("c", 32)
	f.want(t, "two", "reserve", fresh, "reserved")
	f.want(t, "two", "activate", fresh, "active")
	// Retrying retired IDs cannot invalidate or revoke a replacement.
	f.want(t, "one", "reserve", g, "")
	if err := f.pg.RevokePortalGrant(f.ctx, "east", g.Portal, g.ID); err != nil {
		t.Fatal(err)
	}
	f.want(t, "one", "check", fresh, "active")
	if err := f.pg.RevokePortalGrant(f.ctx, "west", fresh.Portal, fresh.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-site revocation")
	}
	if err := f.pg.RevokePortalGrant(f.ctx, "east", "default", fresh.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-portal revocation")
	}
	for range 2 {
		if err := f.pg.RevokePortalGrant(f.ctx, "east", fresh.Portal, fresh.ID); err != nil {
			t.Fatal(err)
		}
	}
	f.want(t, "two", "lookup", fresh, "")
	f.want(t, "one", "check", fresh, "")
	f.want(t, "two", "activate", fresh, "")
	entries, _, err := f.pg.ListPortalGrants(f.ctx, "east", g.Portal, "")
	if err != nil || len(entries) != 2 || entries[0].State != "revoked" || entries[1].State != "revoked" {
		t.Fatalf("grant history %+v %v", entries, err)
	}
	if version, err := f.pg.ConfigVersion(f.ctx); err != nil || version != g.Version {
		t.Fatal("grant operation changed config version")
	}
	var groups []string
	if err := f.pg.pool.QueryRow(f.ctx, "SELECT groups FROM endpoints WHERE mac=$1", g.MAC).Scan(&groups); err != nil || !slices.Equal(groups, []string{"permanent"}) {
		t.Fatalf("static membership changed: %v %v", groups, err)
	}
}

func TestPGPortalGrantConcurrentOwnerLimit(t *testing.T) {
	f := testGrantStore(t)
	g := f.grant
	g.Method, g.Flow, g.Source = "self-register", "registration", ""
	g.Owner, g.DeviceLimit = strings.Repeat("e", 64), 1
	type attempt struct {
		result model.PortalGrantResult
		err    error
		node   string
	}
	const n = 10
	ch := make(chan attempt, n)
	for i := range n {
		b := g
		b.ID = fmt.Sprintf("%032x", i)
		b.MAC = fmt.Sprintf("02:00:00:00:00:%02x", i+1)
		b.Network = fmt.Sprintf("%064x", i)
		b.Subject = "guest:" + b.MAC
		b.Actor = b.Subject
		node := []string{"one", "two"}[i%2]
		go func() {
			r, err := f.send(node, "reserve", b)
			ch <- attempt{r, err, node}
		}()
	}
	var winner attempt
	count := 0
	for range n {
		item := <-ch
		if item.err != nil {
			t.Fatal(item.err)
		}
		if item.result.Allowed {
			count++
			winner = item
		} else if item.result.Reason != "portal device limit" {
			t.Fatalf("unexpected refusal: %s", item.result.Reason)
		}
	}
	if count != 1 || winner.result.Grant.Minutes != 60 {
		t.Fatalf("%d concurrent winners, expected one with default guest limit", count)
	}
	b := *winner.result.Grant
	f.want(t, winner.node, "cancel", b, "revoked")
	f.want(t, winner.node, "cancel", b, "revoked")
	f.want(t, winner.node, "activate", b, "")
	b.ID = strings.Repeat("3", 32)
	f.want(t, "two", "reserve", b, "reserved")
	f.exec(t, "UPDATE site_portal_grants SET expires_at=now()-interval '2 seconds' WHERE state='reserved'")
	f.want(t, "two", "activate", b, "")
	b.ID = strings.Repeat("4", 32)
	f.want(t, "one", "reserve", b, "reserved")
	f.want(t, "one", "activate", b, "active")
	f.exec(t, `INSERT INTO config_versions(version,changelog) VALUES($1,'changed')`, g.Version+1)
	f.want(t, "one", "lookup", b, "")
	f.want(t, "two", "check", b, "")
	b.Version++
	f.want(t, "two", "check", b, "")
	entries, _, err := f.pg.ListPortalGrants(f.ctx, "east", g.Portal, "")
	if err != nil || len(entries) != 3 || entries[0].State != "stale" || entries[1].State != "expired" {
		t.Fatalf("expired/stale states: %+v %v", entries, err)
	}
	b.ID = strings.Repeat("5", 32)
	f.want(t, "two", "reserve", b, "reserved")
}

func TestPGPortalGrantRejectInvalidAccess(t *testing.T) {
	f := testGrantStore(t)
	g := f.grant
	for _, b := range []struct{ id, site, token string }{
		{"one", "west", "token-one"}, {"one", "east", "token-two"}, {"limited", "east", "token-limited"},
	} {
		_, err := f.pg.PortalGrant(f.ctx, Node{ID: b.id, Site: b.site}, b.token, model.PortalGrantRequest{Action: "reserve", Grant: g})
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("invalid enrollment accepted: %v", err)
		}
	}
	for _, change := range []func(*model.PortalGrant){
		func(b *model.PortalGrant) { b.Source = "missing" },
		func(b *model.PortalGrant) { b.Flow = "byod" },
		func(b *model.PortalGrant) { b.Policy = "other" },
		func(b *model.PortalGrant) { b.MAC = "00:00:00:00:00:00" },
		func(b *model.PortalGrant) { b.MAC = "ff:ff:ff:ff:ff:ff" },
		func(b *model.PortalGrant) { b.ID = "bad" },
		func(b *model.PortalGrant) { b.Network = "bad" },
		func(b *model.PortalGrant) { b.Minutes = 91 },
		func(b *model.PortalGrant) { b.RememberMinutes = 31 },
		func(b *model.PortalGrant) { b.EndpointGroup = "permanent" },
		func(b *model.PortalGrant) { b.Actor = "missing"; b.Subject = "missing" },
		func(b *model.PortalGrant) { x := time.Now().Add(-time.Minute); b.LimitUntil = &x },
	} {
		b := g
		change(&b)
		f.want(t, "one", "reserve", b, "")
	}
	f.exec(t, "UPDATE endpoints SET enabled=false")
	f.want(t, "one", "reserve", g, "")
	f.exec(t, `UPDATE endpoints SET enabled=true;
		INSERT INTO mfa_accounts(source,principal,local_account,username) VALUES('local','alice','alice','alice')`)
	if f.want(t, "one", "reserve", g, "reserved").RememberMinutes != 0 ||
		!f.want(t, "one", "activate", g, "active").RememberUntil.IsZero() {
		t.Fatal("MFA enrollment permits reusable login")
	}
	f.want(t, "two", "lookup", g, "")
	f.want(t, "two", "check", g, "active")
	f.exec(t, "DELETE FROM mfa_accounts;UPDATE users SET disabled=true")
	g.ID = strings.Repeat("7", 32)
	f.want(t, "two", "reserve", g, "")
	f.exec(t, "UPDATE users SET disabled=false,groups='{visitors}'")
	g.Method, g.Flow, g.RememberMinutes = "byod", "byod", 10
	f.want(t, "two", "reserve", g, "")
	until := time.Now().Add(65 * time.Second).UTC().Truncate(time.Microsecond)
	f.exec(t, "UPDATE users SET groups='{employee}',expires_at=$1", until)
	f.want(t, "two", "reserve", g, "reserved")
	b := f.want(t, "two", "activate", g, "active")
	if !b.ExpiresAt.Equal(until) || !b.RememberUntil.Equal(until) || b.Minutes != 5 {
		t.Fatal("BYOD or account expiration ignored")
	}
	g.Method, g.Flow, g.Source, g.ID = "signup", "signup", "", strings.Repeat("8", 32)
	g.Actor, g.Subject, g.LimitUntil = "visitor", "guest:"+g.MAC, &until
	f.want(t, "one", "reserve", g, "")
	g.RememberMinutes = 0
	f.want(t, "one", "reserve", g, "reserved")
	f.exec(t, "UPDATE settings SET value=jsonb_set(value,'{portals,0,disabled}','true') WHERE section='portal'")
	f.want(t, "one", "activate", g, "")
}

func TestPGPortalGrantSponsorIdentityAndDeadline(t *testing.T) {
	f := testGrantStore(t)
	until := time.Now().Add(2 * time.Minute).UTC().Truncate(time.Microsecond)
	f.exec(t, `UPDATE settings SET value=jsonb_set(value,'{portals,0}', value#>'{portals,0}' ||
		'{"guest_registration":"approval","registration_device_limit":0,"sponsor_users":["alice"],
		"sponsor_directory":[{"source":"corp","principal":"S-1-5-21-100"}]}'::jsonb ||
		jsonb_build_object('access_until',$1::timestamptz)) WHERE section='portal'`, until)
	f.exec(t, `INSERT INTO identity_sources(name,type,url) VALUES('corp','ad','ldaps://corp.example.test');
		INSERT INTO directory_users(source,principal,username,login_name) VALUES('corp','S-1-5-21-100','alice','alice')`)
	g := f.grant
	g.Method, g.Flow, g.Subject = "sponsor", "registration", "guest:"+g.MAC
	g.Actor = `corp\alice`
	f.want(t, "one", "reserve", g, "")
	g.Actor = `local\alice`
	f.exec(t, `UPDATE settings SET value=value || '{"guest_group":"training"}'::jsonb WHERE section='portal';
		UPDATE users SET groups='{employee,TRAINING}' WHERE username='alice'`)
	f.want(t, "one", "reserve", g, "")
	f.exec(t, `UPDATE users SET groups='{employee}' WHERE username='alice'`)
	f.want(t, "one", "reserve", g, "reserved")
	active := f.want(t, "one", "activate", g, "active")
	if !active.ExpiresAt.Equal(until) || !active.RememberUntil.Equal(until) {
		t.Fatal("event deadline ignored")
	}
	f.exec(t, `UPDATE users SET groups='{employee,Guest}' WHERE username='alice'`)
	f.want(t, "two", "lookup", g, "")
	f.want(t, "one", "check", g, "")
	g.Actor, g.Source, g.ID = `corp\alice`, "corp", strings.Repeat("e", 32)
	f.want(t, "one", "reserve", g, "")
	g.SponsorSID = "S-1-5-21-100"
	f.want(t, "one", "reserve", g, "reserved")
	f.want(t, "one", "activate", g, "active")
	f.want(t, "two", "lookup", g, "active")
	f.exec(t, `UPDATE identity_sources SET default_groups='{training}' WHERE name='corp'`)
	f.want(t, "two", "lookup", g, "")
	f.want(t, "one", "check", g, "")
	f.exec(t, `UPDATE identity_sources SET default_groups='{}' WHERE name='corp'`)
	f.exec(t, "UPDATE directory_users SET disabled=true")
	f.want(t, "two", "lookup", g, "")
	f.want(t, "one", "check", g, "")
}

func TestPGPortalGrantActivationQuotaLock(t *testing.T) {
	f := testGrantStore(t)
	g := f.grant
	g.Method, g.Flow, g.Source = "self-register", "registration", ""
	g.Actor, g.Subject = "guest:"+g.MAC, "guest:"+g.MAC
	g.Owner, g.DeviceLimit = strings.Repeat("f", 64), 1
	f.want(t, "one", "reserve", g, "reserved")
	tx, err := f.pg.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err = tx.Exec(f.ctx, `SELECT pg_advisory_xact_lock(2,hashtext($1))`, "east/office/"+g.Owner); err != nil {
		t.Fatal(err)
	}
	// The activation only carries the binding. The grant owner is recovered
	// from the transaction and cannot be bypassed by an incomplete payload.
	g.Owner, g.DeviceLimit = "", 0
	ctx, cancel := context.WithTimeout(f.ctx, 200*time.Millisecond)
	defer cancel()
	_, err = f.pg.PortalGrant(ctx, Node{Site: "east", ID: "one"}, "token-one", model.PortalGrantRequest{Action: "activate", Grant: g})
	if err == nil || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("activation ignored quota lock: %v", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	f.want(t, "one", "check", g, "reserved")
	f.exec(t, "UPDATE nodes SET created_at=created_at + interval '1 second' WHERE id='one'")
	f.want(t, "one", "activate", g, "")
}

func TestPGPortalGrantListPrioritizesLiveAndFiltersBeforeLimit(t *testing.T) {
	f := testGrantStore(t)
	g := f.grant
	f.want(t, "one", "reserve", g, "reserved")
	f.want(t, "one", "activate", g, "active")
	f.exec(t, `INSERT INTO site_portal_grants
		(site,id,portal,network,mac,version,issuing_node,issuing_node_created,owner_key,flow,method,actor,
		 subject,source,sponsor_sid,endpoint_group,policy,device_limit,minutes,remember_minutes,limit_until,state,created_at,expires_at)
		SELECT site,md5(n::text),portal,repeat(md5(n::text),2),'02:00:00:00:00:02',version,issuing_node,issuing_node_created,owner_key,
		flow,method,actor,subject,source,sponsor_sid,endpoint_group,policy,device_limit,minutes,remember_minutes,
		limit_until,'revoked',created_at+n*interval '1 millisecond',expires_at FROM site_portal_grants,generate_series(1,501) n`)
	entries, truncated, err := f.pg.ListPortalGrants(f.ctx, "east", g.Portal, "")
	if err != nil || !truncated || len(entries) != 500 || entries[0].ID != g.ID {
		t.Fatalf("live grant hidden behind history: %d %v %v", len(entries), truncated, err)
	}
	f.exec(t, "UPDATE site_portal_grants SET state='active' WHERE mac<>$1", g.MAC)
	entries, truncated, err = f.pg.ListPortalGrants(f.ctx, "east", g.Portal, g.MAC)
	if err != nil || truncated || len(entries) != 1 || entries[0].ID != g.ID {
		t.Fatalf("MAC search did not cover full data: %d %v %v", len(entries), truncated, err)
	}
}
