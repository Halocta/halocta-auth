package store

import (
	"errors"
	"strings"
	"testing"
)

func TestManagementSiteIsolation(t *testing.T) {
	f := testGrantStore(t)
	f.exec(t, `INSERT INTO authn_logs(ts,node_id,protocol,username,method,result,site) VALUES
 (now()-interval '2 minutes','one','radius','east','pap','success','east'),
 (now(),'other','radius','west','pap','success','west'),
 (now(),'','radius','unassigned','pap','success','');
 INSERT INTO authz_logs(ts,protocol,username,kind,result,site)
 SELECT ts,protocol,username,'login',result,site FROM authn_logs;
 INSERT INTO acct_radius(ts,node_id,username,status,site) SELECT ts,node_id,username,'start',site FROM authn_logs;
 INSERT INTO acct_tacacs(ts,node_id,protocol,session_id,kind,username,site)
 SELECT ts,node_id,'tacacs',1,'start',username,site FROM authn_logs;
 INSERT INTO radius_site_sessions(id,node,nas,session_id,username,started_at,last_seen,active)
 VALUES (201,'one','192.0.2.1','a','alice',now(),now(),true),
        (202,'other','192.0.2.2','b','bob',now(),now(),true)`)
	ctx := WithManagementScope(f.ctx, []string{"east"}, nil)
	// The more recent rows at another site and without a site must not consume the page.
	got, err := f.pg.LookupAuthLog(ctx, AuthLogFilter{Limit: 1})
	if err != nil || len(got) != 1 || got[0].Username != "east" {
		t.Fatalf("authn %v %v", got, err)
	}
	for _, site := range []string{"west", "-"} {
		got, err = f.pg.LookupAuthLog(ctx, AuthLogFilter{Site: site, Limit: 10})
		if err != nil || len(got) != 0 {
			t.Fatalf("unapproved site %q %v %v", site, got, err)
		}
	}
	got, err = f.pg.LookupAuthLog(WithManagementScope(f.ctx, nil, nil), AuthLogFilter{Limit: 10})
	if err != nil || len(got) != 0 {
		t.Fatalf("empty scope %v %v", got, err)
	}
	got, err = f.pg.LookupAuthLog(f.ctx, AuthLogFilter{Limit: 10})
	if err != nil || len(got) != 3 {
		t.Fatalf("unrestricted %v %v", got, err)
	}
	z, err := f.pg.LookupAuthzLog(ctx, AuthzLogFilter{Limit: 1})
	if err != nil || len(z) != 1 || z[0].Username != "east" {
		t.Fatalf("authz %v %v", z, err)
	}
	a, err := f.pg.LookupAcctRadius(ctx, AcctFilter{Limit: 1})
	if err != nil || len(a) != 1 || a[0].Username != "east" {
		t.Fatalf("radius %v %v", a, err)
	}
	c, err := f.pg.LookupAcct(ctx, AcctFilter{Limit: 1})
	if err != nil || len(c) != 1 || c[0].Username != "east" {
		t.Fatalf("tacacs %v %v", c, err)
	}
	entries, err := f.pg.RadiusSiteSessions(ctx)
	if err != nil || len(entries) != 1 || entries[0].Site != "east" {
		t.Fatalf("sessions %v %v", entries, err)
	}
	if _, err = f.pg.EnqueueRadiusDisconnect(ctx, 202); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unapproved disconnect %v", err)
	}
	job, err := f.pg.EnqueueRadiusDisconnect(ctx, 201)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pg.RadiusDisconnectResult(WithManagementScope(f.ctx, []string{"west"}, nil), job); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unapproved result %v", err)
	}
	if _, err = f.pg.RadiusDisconnectResult(ctx, job); err != nil {
		t.Fatal(err)
	}
}

func TestManagementPortalIsolation(t *testing.T) {
	f := testGrantStore(t)
	id := strings.Repeat("d", 32)
	f.exec(t, `UPDATE settings SET value=jsonb_set(value,'{portals,0,app_scope}',to_jsonb($1::text)) WHERE section='portal'`, id)
	g := f.want(t, "one", "reserve", f.grant, "reserved")
	for _, tc := range []struct{ site, portal string }{{"east", "default"}, {"west", id}, {"east", "office"}} {
		ctx := WithManagementScope(f.ctx, []string{tc.site}, []string{tc.portal})
		if _, _, err := f.pg.ListPortalGrants(ctx, "east", "office", ""); !errors.Is(err, ErrNotFound) {
			t.Fatal("out of scope list", err)
		}
		if err := f.pg.RevokePortalGrant(ctx, "east", "office", g.ID); !errors.Is(err, ErrNotFound) {
			t.Fatal("out of scope revoke", err)
		}
	}
	ctx := WithManagementScope(f.ctx, []string{"east"}, []string{id})
	grants, _, err := f.pg.ListPortalGrants(ctx, "east", "office", "")
	if err != nil || len(grants) != 1 || grants[0].State != "reserved" {
		t.Fatalf("%+v %v", grants, err)
	}
	if err := f.pg.RevokePortalGrant(ctx, "east", "office", g.ID); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `INSERT INTO config_versions(version) SELECT max(version)+1 FROM config_versions`)
	if grants, _, err := f.pg.ListPortalGrants(ctx, "east", "office", ""); err != nil || len(grants) > 0 {
		t.Fatalf("stale grant %v %v", grants, err)
	}
}
