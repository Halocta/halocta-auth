package store

import (
	"errors"
	"slices"
	"testing"

	"halocta/internal/model"
)

func TestPGEndpointPolicyGroups(t *testing.T) {
	pg, ctx := distTestStore(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	p := model.Policy{Name: "endpoint", Enabled: true, Match: model.Match{Protocol: "radius", EndpointGroups: []string{"approved"}}}
	must(pg.UpsertGroup(ctx, "user", GroupRecord{Name: "approved"}))
	if err := pg.UpsertPolicy(ctx, p); !errors.Is(err, ErrEndpointPolicyGroup) {
		t.Fatalf("unknown endpoint group: %v", err)
	}
	must(pg.UpsertGroup(ctx, "endpoint", GroupRecord{Name: "visitors"}))
	must(pg.UpsertGroup(ctx, "endpoint", GroupRecord{Name: "approved", Parent: "visitors", Description: "Devices"}))
	must(pg.UpsertPolicy(ctx, p))
	if err := pg.DeleteGroup(ctx, "endpoint", "approved"); !errors.Is(err, ErrEndpointPolicyReference) {
		t.Fatalf("deleted referenced group: %v", err)
	}
	p.Match.EndpointGroups = nil
	p.Match.Rules = []model.Condition{{Field: "endpoint_groups", Values: []string{"approved", "visitors"}}}
	p.Enabled = false
	must(pg.UpsertPolicy(ctx, p))
	if err := pg.DeleteGroup(ctx, "endpoint", "approved"); !errors.Is(err, ErrEndpointPolicyReference) {
		t.Fatalf("deleted group in disabled numbered condition: %v", err)
	}
	export, _, err := pg.LoadExportConfig(ctx)
	must(err)
	if len(export.EndpointGroups) != 2 || export.EndpointGroups[0].Parent != "visitors" || export.EndpointGroups[0].Description != "Devices" {
		t.Fatalf("incomplete export: %+v", export.EndpointGroups)
	}
	must(pg.DeletePolicy(ctx, p.Name))
	must(pg.DeleteGroup(ctx, "endpoint", "approved"))
	must(pg.DeleteGroup(ctx, "endpoint", "visitors"))
	must(pg.ImportConfig(ctx, export))
	cfg, v, err := pg.LoadConfig(ctx)
	must(err)
	if !slices.Equal(cfg.EndpointGroups, export.EndpointGroups) || len(cfg.Policies) != 1 || !cfg.Policies[0].Match.UsesEndpointGroups() {
		t.Fatalf("restore failed: %+v %+v", cfg.EndpointGroups, cfg.Policies)
	}
	for _, tc := range []struct {
		groups []model.EndpointGroup
		want   error
	}{
		{[]model.EndpointGroup{{Name: "visitors", Parent: "approved"}}, ErrGroupCycle},
		{[]model.EndpointGroup{{Name: "orphan", Parent: "missing"}}, ErrGroupParent},
		{[]model.EndpointGroup{{Name: "same"}, {Name: "same"}}, ErrEndpointPolicyGroup},
	} {
		bad := cfg
		bad.EndpointGroups = tc.groups
		if err := pg.ImportConfig(ctx, bad); !errors.Is(err, tc.want) {
			t.Fatalf("invalid import: %v; want %v", err, tc.want)
		}
	}
	invalid := cfg
	invalid.Policies = []model.Policy{{Name: "bad", Match: model.Match{EndpointGroups: []string{"unknown"}}}}
	if err := pg.ImportConfig(ctx, invalid); !errors.Is(err, ErrEndpointPolicyGroup) {
		t.Fatalf("unknown policy group on import: %v", err)
	}
	_, after, err := pg.LoadConfig(ctx)
	must(err)
	if v != after {
		t.Fatal("failed restore changed configuration")
	}
	cfg.EndpointGroups = nil
	cfg.Policies = nil
	must(pg.ImportConfig(ctx, cfg))
	restored, _, err := pg.LoadConfig(ctx)
	must(err)
	if !slices.Equal(restored.EndpointGroups, export.EndpointGroups) {
		t.Fatal("older backup cleared endpoint groups")
	}
}
