package store

import (
	"fmt"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/session"
)

func TestPGAuthnClientCorrelation(t *testing.T) {
	pg, ctx := distTestStore(t)
	const site, node, nas = "audit-east", "audit-node", "192.0.2.1"
	const client = "198.51.100.25"
	now := time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)
	for _, name := range []string{site, "audit-west"} {
		if err := pg.UpsertSite(ctx, Site{Name: name}); err != nil {
			t.Fatal(err)
		}
	}
	for _, network := range []struct{ site, id, cidr string }{
		{site, "office", "198.51.100.0/24"},
		{site, "guest", "203.0.113.0/24"},
		{"audit-west", "office", "198.51.100.0/24"},
	} {
		_, err := pg.pool.Exec(ctx, `INSERT INTO site_dhcp_networks (site,id,generation,settings)
		    VALUES ($1,$2,1,jsonb_build_object('cidr',$3::text,'nas_ips',jsonb_build_array($4::text)))`,
			network.site, network.id, network.cidr, nas)
		if err != nil {
			t.Fatal(err)
		}
	}
	type sample struct {
		site, network string
		age           time.Duration
	}
	timely := &sample{site, "office", 10 * time.Second}
	cases := []struct {
		name            string
		change          func(*model.RadiusAcctEvent)
		profile         *sample
		nextObservation time.Duration
		hostnameOnly    bool
		denied          bool
		extraIP         string
		wantIP          string
		wantBrand       bool
		wantHostname    bool
	}{
		{name: "start", wantIP: client},
		{name: "unusable update cannot hide valid address", extraIP: "127.0.0.1", wantIP: client},
		{name: "NAS address is not client evidence", change: func(e *model.RadiusAcctEvent) { e.FramedIP = e.NASIP }},
		{name: "update with elapsed time", change: func(e *model.RadiusAcctEvent) {
			e.Status, e.SessionTime, e.Time = "update", 600, e.Time.Add(10*time.Minute)
		}, wantIP: client},
		{name: "update absent session age", change: func(e *model.RadiusAcctEvent) { e.Status = "update" }},
		{name: "start predates login", change: func(e *model.RadiusAcctEvent) { e.Time = now.Add(-time.Second) }},
		{name: "unrelated later session", change: func(e *model.RadiusAcctEvent) { e.Time = now.Add(10 * time.Minute) }},
		{name: "cross user", change: func(e *model.RadiusAcctEvent) { e.Username = "other" }},
		{name: "cross site", change: func(e *model.RadiusAcctEvent) { e.Site = "audit-west" }},
		{name: "cross node", change: func(e *model.RadiusAcctEvent) { e.Node = "other" }},
		{name: "cross NAS", change: func(e *model.RadiusAcctEvent) { e.NASIP = "192.0.2.2" }},
		{name: "cross MAC", change: func(e *model.RadiusAcctEvent) { e.Endpoint.MAC = "02:ff:ff:ff:ff:ff" }},
		{name: "cross SSID", change: func(e *model.RadiusAcctEvent) { e.Endpoint.SSID = "guest" }},
		{name: "denied login", denied: true, profile: timely},
		{name: "conflicting addresses", extraIP: "198.51.100.26", profile: timely},
		{name: "same network timely fingerprint and hostname", profile: timely, wantIP: client, wantBrand: true, wantHostname: true},
		{name: "hostname without an inferred platform", profile: timely, hostnameOnly: true, wantIP: client, wantHostname: true},
		{name: "newer hostname does not replace historical evidence", profile: timely, nextObservation: 5 * time.Minute, wantIP: client, wantBrand: true},
		{name: "recent hostname with an older fingerprint", profile: &sample{site, "office", -2 * time.Hour}, nextObservation: 2 * time.Hour, wantIP: client, wantHostname: true},
		{name: "same MAC fingerprint on other subnet", profile: &sample{site, "guest", 10 * time.Second}, wantIP: client},
		{name: "same MAC fingerprint on other site", profile: &sample{"audit-west", "office", 10 * time.Second}, wantIP: client},
		{name: "stale fingerprint", profile: &sample{site, "office", -2 * time.Hour}, wantIP: client},
		{name: "future fingerprint", profile: &sample{site, "office", time.Hour}, wantIP: client},
	}
	baseLogin := func(username, mac string) model.AuthEvent {
		return model.AuthEvent{Time: now, Node: node, Site: site, Protocol: "radius", Username: username,
			NASIP: nas, Method: "pap", Result: "success", Endpoint: &model.RadiusEndpointInfo{MAC: mac, SSID: "office"}}
	}
	start := func(a model.AuthEvent) model.RadiusAcctEvent {
		endpoint := *a.Endpoint
		return model.RadiusAcctEvent{Time: a.Time.Add(4 * time.Second), Node: a.Node, Site: a.Site,
			Username: a.Username, NASIP: a.NASIP, Status: "start", SessionID: "session-" + a.Username,
			FramedIP: client, Endpoint: &endpoint}
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			login := baseLogin(fmt.Sprintf("station-%d", i), fmt.Sprintf("02:00:00:00:10:%02x", i))
			if tc.denied {
				login.Result = "denied"
			}
			event := start(login)
			if tc.change != nil {
				tc.change(&event)
			}
			if err := pg.WriteAuthLog(ctx, []model.AuthEvent{login}); err != nil {
				t.Fatal(err)
			}
			accounting := []model.RadiusAcctEvent{event}
			if tc.extraIP != "" {
				other := event
				other.FramedIP, other.Time = tc.extraIP, event.Time.Add(time.Second)
				accounting = append(accounting, other)
			}
			if err := pg.WriteAcctRadius(ctx, accounting); err != nil {
				t.Fatal(err)
			}
			if sample := tc.profile; sample != nil {
				at := now.Add(sample.age)
				lastSeen := at.Add(tc.nextObservation)
				observation := model.DHCPObservation{Network: sample.network, MAC: login.Endpoint.MAC, Platform: "Apple",
					Confidence: "inferred", FingerprintAt: at, Evidence: "option 55", IP: "198.51.100.99", AssignedIP: "198.51.100.98",
					ObservedAt: lastSeen, Hostname: "office-client"}
				if tc.hostnameOnly {
					observation.Platform, observation.Confidence, observation.Evidence, observation.FingerprintAt = "", "unknown", "", time.Time{}
				}
				_, err := pg.pool.Exec(ctx, `INSERT INTO site_dhcp_observations(site,network,generation,mac,node,first_seen,last_seen,observation)
					VALUES($1,$2,1,$3,$4,$5,$6,$7)`, sample.site, sample.network, login.Endpoint.MAC, node, at, lastSeen, observation)
				if err != nil {
					t.Fatal(err)
				}
			}
			rows, err := pg.LookupAuthLog(ctx, AuthLogFilter{Protocol: "radius", Username: login.Username, Limit: 5})
			if err != nil || len(rows) != 1 {
				t.Fatalf("lookup: %d rows, %v", len(rows), err)
			}
			got := rows[0]
			if got.ClientIP != tc.wantIP || (got.ClientIPSource == "accounting") != (tc.wantIP != "") || got.Endpoint == nil || got.Endpoint.MAC != login.Endpoint.MAC {
				t.Fatalf("got client %q from %q, endpoint %+v; want %q", got.ClientIP, got.ClientIPSource, got.Endpoint, tc.wantIP)
			}
			if tc.extraIP == "127.0.0.1" {
				found, err := pg.LookupAuthLog(ctx, AuthLogFilter{Protocol: "radius", Username: login.Username, Q: tc.extraIP, Limit: 1})
				if err != nil || len(found) != 0 {
					t.Fatalf("invalid address search returned %d rows, %v", len(found), err)
				}
			}
			profile := got.Endpoint.DHCP
			if (profile != nil) != (tc.wantBrand || tc.wantHostname) {
				t.Fatalf("historical DHCP observation %+v, want fingerprint %t, hostname %t", profile, tc.wantBrand, tc.wantHostname)
			}
			if profile != nil && ((profile.Platform == "Apple") != tc.wantBrand ||
				(profile.Hostname == "office-client") != tc.wantHostname || profile.AssignedIP != "" || profile.IP != "") {
				t.Fatalf("historical DHCP observation %+v, want Apple %t and hostname %t without a lease", profile, tc.wantBrand, tc.wantHostname)
			}
		})
	}
	t.Run("subsequent login owns its start", func(t *testing.T) {
		first := baseLogin("two-attempts", "02:00:00:00:fe:02")
		second := first
		second.Time = first.Time.Add(3 * time.Second)
		if err := pg.WriteAuthLog(ctx, []model.AuthEvent{first, second}); err != nil {
			t.Fatal(err)
		}
		if err := pg.WriteAcctRadius(ctx, []model.RadiusAcctEvent{start(second)}); err != nil {
			t.Fatal(err)
		}
		rows, err := pg.LookupAuthLog(ctx, AuthLogFilter{Username: first.Username, Limit: 10})
		if err != nil || len(rows) != 2 {
			t.Fatalf("lookup: %d rows, %v", len(rows), err)
		}
		if !rows[0].Time.Equal(second.Time) || rows[0].ClientIP != client || rows[1].ClientIP != "" {
			t.Fatalf("misattributed accounting: %+v", rows)
		}
	})
	t.Run("client IP search before result limit", func(t *testing.T) {
		first := baseLogin("past-connection", "02:00:00:00:fe:01")
		event := start(first)
		event.FramedIP = "198.51.100.240"
		logins := []model.AuthEvent{first}
		for i := 1; i <= 5; i++ {
			later := first
			later.Time = first.Time.Add(time.Duration(i) * time.Hour)
			logins = append(logins, later)
		}
		if err := pg.WriteAuthLog(ctx, logins); err != nil {
			t.Fatal(err)
		}
		if err := pg.WriteAcctRadius(ctx, []model.RadiusAcctEvent{event}); err != nil {
			t.Fatal(err)
		}
		rows, err := pg.LookupAuthLog(ctx, AuthLogFilter{Protocol: "radius", Q: event.FramedIP, Limit: 1})
		if err != nil || len(rows) != 1 {
			t.Fatalf("lookup: %d rows, %v", len(rows), err)
		}
		if rows[0].Username != first.Username || !rows[0].Time.Equal(first.Time) || rows[0].ClientIP != event.FramedIP {
			t.Fatalf("wrong match: %+v", rows[0])
		}
	})
	t.Run("limited legacy source preserves original rows", func(t *testing.T) {
		login := baseLogin("legacy-audit", "02:00:00:00:fe:03")
		login.RemAddr = "198.51.100.193"
		if err := pg.WriteAuthLog(ctx, []model.AuthEvent{login}); err != nil {
			t.Fatal(err)
		}
		if _, err := pg.pool.Exec(ctx, "ALTER TABLE site_dhcp_observations RENAME TO legacy_observations"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if _, err := pg.pool.Exec(ctx, "ALTER TABLE legacy_observations RENAME TO site_dhcp_observations"); err != nil {
				t.Error(err)
			}
		})
		f := AuthLogFilter{Protocol: "radius", Username: login.Username, Q: login.RemAddr, Site: site, Node: node, NASIP: nas,
			Result: "success", Method: login.Method, From: now.Add(-time.Minute), To: now.Add(time.Minute), EndpointMAC: login.Endpoint.MAC, Limit: 1}
		rows, err := pg.LookupAuthLog(ctx, f)
		if err != nil || len(rows) != 1 {
			t.Fatalf("original audit entry: %d rows, %v", len(rows), err)
		}
		got := rows[0]
		if got.RemAddr != login.RemAddr || got.ClientIP != "" || got.Endpoint == nil || got.Endpoint.MAC != login.Endpoint.MAC {
			t.Fatalf("changed original entry on legacy fallback: %+v", got)
		}
	})
}

func TestPGLegacyRadiusSessionClientIPs(t *testing.T) {
	pg, ctx := distTestStore(t)
	const site, node, nas, user = "legacy-east", "legacy-node", "192.0.2.1", "same-user"
	const mac, otherMAC, ip = "02:01:02:03:04:05", "02:01:02:03:04:06", "198.51.100.43"
	started := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	if err := pg.UpsertSite(ctx, Site{Name: site}); err != nil {
		t.Fatal(err)
	}
	if err := pg.CreateNode(ctx, Node{ID: node, Site: site, Services: []string{"radius"}}, "enroll", started.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	newAccounting := func(id, location string) model.RadiusAcctEvent {
		return model.RadiusAcctEvent{Node: node, Site: location, NASIP: nas, Username: user, SessionID: id,
			Status: "start", Time: started, FramedIP: ip, Endpoint: &model.RadiusEndpointInfo{MAC: mac}}
	}
	t.Run("site projection before address column was populated", func(t *testing.T) {
		cases := []struct {
			id     string
			change func(*model.RadiusAcctEvent)
			want   string
		}{
			{"from-start", nil, ip},
			{"from-update", func(e *model.RadiusAcctEvent) {
				e.Status = "update"
				e.SessionTime = 20
				e.Time = started.Add(20 * time.Second)
			}, ip},
			{"wrong-node", func(e *model.RadiusAcctEvent) { e.Node = "other-node" }, ""},
			{"wrong-id", func(e *model.RadiusAcctEvent) { e.SessionID = "other-session" }, ""},
			{"wrong-mac", func(e *model.RadiusAcctEvent) { e.Endpoint.MAC = otherMAC }, ""},
			{"old-reuse", func(e *model.RadiusAcctEvent) { e.Time = started.Add(-time.Hour) }, ""},
		}
		for _, tc := range cases {
			_, err := pg.pool.Exec(ctx, `INSERT INTO radius_site_sessions
				(node,nas,session_id,username,started_at,last_seen,active,endpoint_info,framed_ip)
				VALUES ($1,$2,$3,$4,$5,$6,true,$7,NULL)`, node, nas, tc.id, user, started, started.Add(30*time.Second), &model.RadiusEndpointInfo{MAC: mac})
			if err != nil {
				t.Fatal(err)
			}
			ev := newAccounting(tc.id, site)
			if tc.change != nil {
				tc.change(&ev)
			}
			if err := pg.WriteAcctRadius(ctx, []model.RadiusAcctEvent{ev}); err != nil {
				t.Fatal(err)
			}
		}
		rows, err := pg.RadiusSiteSessions(ctx)
		if err != nil || len(rows) != len(cases) {
			t.Fatalf("projected sessions: %d, %v", len(rows), err)
		}
		got := map[string]string{}
		for _, r := range rows {
			got[r.AccountingID] = r.FramedIP
		}
		for _, tc := range cases {
			if v, found := got[tc.id]; !found || v != tc.want {
				t.Errorf("session %s: IP %q present %t, want %q", tc.id, v, found, tc.want)
			}
		}
	})

	t.Run("archived address also constrains the DHCP fingerprint", func(t *testing.T) {
		for _, tc := range []struct {
			name, observedIP string
			nasIPs           []string
			wantFingerprint  bool
		}{
			{"scope matched by address", ip, []string{}, true},
			{"explicit NAS but different client address", "198.51.100.99", []string{nas}, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				const network = "archived-ip-network"
				scope := model.DHCPNetwork{ID: network, Mode: "server", CIDR: "198.51.100.0/24", NASIPs: tc.nasIPs}
				_, err := pg.pool.Exec(ctx, `INSERT INTO site_dhcp_networks(site,id,generation,settings) VALUES ($1,$2,1,$3)
					ON CONFLICT (site,id) DO UPDATE SET settings=EXCLUDED.settings`, site, network, scope)
				if err != nil {
					t.Fatal(err)
				}
				fingerprint := model.DHCPObservation{Network: network, MAC: mac, Platform: "Apple", Confidence: "inferred", IP: tc.observedIP}
				_, err = pg.pool.Exec(ctx, `INSERT INTO site_dhcp_observations(site,network,generation,mac,node,first_seen,last_seen,observation)
					VALUES ($1,$2,1,$3,$4,$5,$5,$6) ON CONFLICT (site,network,mac) DO UPDATE SET observation=EXCLUDED.observation`,
					site, network, mac, node, started, fingerprint)
				if err != nil {
					t.Fatal(err)
				}
				ev := newAccounting("archive-profile-"+tc.name, site)
				if err := pg.WriteAcctRadius(ctx, []model.RadiusAcctEvent{ev}); err != nil {
					t.Fatal(err)
				}
				_, err = pg.pool.Exec(ctx, `INSERT INTO radius_site_sessions(node,nas,session_id,username,started_at,last_seen,active,endpoint_info,framed_ip)
					VALUES ($1,$2,$3,$4,$5,$5,true,$6,NULL)`, node, nas, ev.SessionID, user, started, ev.Endpoint)
				if err != nil {
					t.Fatal(err)
				}
				rows, err := pg.RadiusSiteSessions(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range rows {
					if r.AccountingID != ev.SessionID {
						continue
					}
					if r.FramedIP != ip || r.Endpoint == nil {
						t.Fatalf("missing accounting evidence: %+v", r)
					}
					dhcp := r.Endpoint.DHCP
					if (dhcp != nil) != tc.wantFingerprint || dhcp != nil && dhcp.Platform != "Apple" {
						t.Fatalf("framed IP %q, observed IP %q, linked fingerprint %+v, want attached %t", r.FramedIP, tc.observedIP, dhcp, tc.wantFingerprint)
					}
					return
				}
				t.Fatalf("session not returned: %s", ev.SessionID)
			})
		}
	})
	t.Run("local registry accounting lookup", func(t *testing.T) {
		cases := []struct {
			id     string
			change func(*session.Entry)
			want   string
		}{
			{"registry-match", nil, ip},
			{"missing-mac", func(s *session.Entry) { s.Endpoint = nil }, ""},
			{"missing-user", func(s *session.Entry) { s.Username = "" }, ""},
			{"missing-start", func(s *session.Entry) { s.StartedAt = "" }, ""},
			{"wrong-mac", func(s *session.Entry) { s.Endpoint.MAC = otherMAC }, ""},
			{"wrong-nas", func(s *session.Entry) { s.NAS = "192.0.2.2" }, ""},
			{"cross-site", func(s *session.Entry) { s.Site = site }, ""},
			{"wrong-protocol", func(s *session.Entry) { s.Protocol = "tacacs" }, ""},
			{"stale-id", func(s *session.Entry) { s.StartedAt = started.Add(-time.Hour).Format(time.RFC3339) }, ""},
			{"already-present", func(s *session.Entry) { s.FramedIP = "198.51.100.98" }, "198.51.100.98"},
			{"ambiguous-address", nil, ""},
			{"ambiguous-node", nil, ""},
		}
		var records []model.RadiusAcctEvent
		var sessions []session.Entry
		for _, tc := range cases {
			s := session.Entry{Protocol: "radius", ID: tc.id, Username: user, NAS: nas, Endpoint: &model.RadiusEndpointInfo{MAC: mac},
				StartedAt: started.Add(time.Second).Format(time.RFC3339)}
			if tc.change != nil {
				tc.change(&s)
			}
			sessions = append(sessions, s)
			ev := newAccounting(tc.id, "")
			records = append(records, ev)
			switch tc.id {
			case "ambiguous-address":
				ev.FramedIP = "198.51.100.44"
				records = append(records, ev)
			case "ambiguous-node":
				ev.Node = "another-node"
				records = append(records, ev)
			}
		}
		if err := pg.WriteAcctRadius(ctx, records); err != nil {
			t.Fatal(err)
		}
		if err := pg.FillLocalRadiusClientIPs(ctx, sessions); err != nil {
			t.Fatal(err)
		}
		for i, tc := range cases {
			if s := sessions[i]; s.FramedIP != tc.want {
				t.Errorf("registry entry %s: IP %q, want %q", s.ID, s.FramedIP, tc.want)
			}
		}
	})
}
