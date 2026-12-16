package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"halocta/internal/model"
)

func TestPGUsageCountsIdentitiesAcrossSites(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skipf("set %s to run PostgreSQL tests", pgTestDSN)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	applySchema(t, ctx, db)
	now := time.Now().UTC()
	base := model.AuthEvent{Time: now.Add(-time.Hour), Node: "n", Site: "east", Protocol: "radius", Method: "pap", Username: "chris", Source: "local", Result: "success", Reason: "staff SSLVPN", Endpoint: &model.RadiusEndpointInfo{PortType: "Virtual", AccessType: "vpn-ssl"}}
	events := []model.AuthEvent{base}
	for _, change := range []func(*model.AuthEvent){
		func(e *model.AuthEvent) { e.Site = "west" },
		func(e *model.AuthEvent) { e.Source = "ad" },
		func(e *model.AuthEvent) { e.Result = "denied" },
		func(e *model.AuthEvent) {
			e.Reason = "custom remote"
			e.Endpoint = &model.RadiusEndpointInfo{PortType: "Virtual"}
		},
		func(e *model.AuthEvent) { e.Endpoint = &model.RadiusEndpointInfo{PortType: "Virtual"} },
		func(e *model.AuthEvent) {
			e.Endpoint = &model.RadiusEndpointInfo{PortType: "Virtual", AccessType: "management"}
		},
		func(e *model.AuthEvent) {
			e.Reason = "staff"
			e.Endpoint = &model.RadiusEndpointInfo{AccessType: "vpn-ikev2"}
		},
		func(e *model.AuthEvent) {
			e.Reason = "branch staff"
			e.Endpoint = &model.RadiusEndpointInfo{AccessType: "vpn", AccessPolicy: e.Reason}
		},
		func(e *model.AuthEvent) { e.Endpoint = &model.RadiusEndpointInfo{SSID: "staff"} },
		func(e *model.AuthEvent) { e.Username = model.ProbeUser },
		func(e *model.AuthEvent) { e.Time = now.Add(-48 * time.Hour) },
	} {
		e := base
		change(&e)
		events = append(events, e)
	}
	if err := db.WriteAuthLog(ctx, events); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		filter, result string
		want           int
	}{
		{"vpn", "", 6}, {"vpn-ssl", "failure", 1}, {"vpn-ikev2", "success", 1},
		{"management", "", 1}, {"unknown", "", 2}, {"wireless", "", 1},
	} {
		f := AuthLogFilter{Protocol: "radius", AccessType: tc.filter, Result: tc.result, NotUser: model.ProbeUser, From: now.Add(-24 * time.Hour), Limit: 20}
		for _, evidence := range []string{"", authHistoricalDHCP} {
			got, err := db.lookupNetworkAuth(ctx, f, evidence)
			if err != nil || len(got) != tc.want {
				t.Fatalf("access %s %s got %d, want %d: %v", tc.filter, tc.result, len(got), tc.want, err)
			}
		}
	}
	east := "east"
	for _, tc := range []struct {
		scenario, policy        string
		site                    *string
		accounts, logins, cross int
	}{
		{"vpn", "", nil, 2, 5, 1}, {"vpn-ssl", "", nil, 2, 3, 1}, {"vpn-ikev2", "", nil, 1, 1, 0}, {"management", "", nil, 1, 1, 0}, {"other", "", nil, 1, 2, 0}, {"vpn", "", &east, 2, 4, 0}, {"wireless", "", nil, 1, 1, 0}, {"policy", "custom remote", nil, 1, 1, 0},
	} {
		f := UsageFilter{From: now.Add(-24 * time.Hour), Until: now, Scenario: tc.scenario, Policy: tc.policy, Site: tc.site, Page: 1}
		raw, err := db.UsageReport(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var v struct {
			Accounts, Logins int
			Cross            int `json:"cross_site"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatal(err)
		}
		if v.Accounts != tc.accounts || v.Logins != tc.logins || v.Cross != tc.cross {
			t.Errorf("%s site %v: unexpected totals %+v", tc.scenario, tc.site, v)
		}
		users := 0
		err = db.ExportUsage(ctx, f, func(_, _ string, _, _ int, _, _ time.Time) error { users++; return nil })
		if err != nil || users != tc.accounts {
			t.Errorf("%s export: %d identities, %v", tc.scenario, users, err)
		}
	}
}
