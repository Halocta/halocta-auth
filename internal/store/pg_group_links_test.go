package store

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"

	"halocta/internal/model"
)

func TestPGGroupLinks(t *testing.T) {
	dsn := os.Getenv(pgTestDSN)
	if dsn == "" {
		t.Skip("requires an isolated test database")
	}
	ctx := context.Background()
	p, err := OpenPG(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	applySchema(t, ctx, p)
	const dn = `CN=Wireless\, Staff,OU=Office,DC=example,DC=test`
	const ou = "OU=Office,DC=example,DC=test"
	src := model.IdentitySource{Name: "ad", Type: "ad", URL: "ldaps://example.test", GroupMap: map[string][]string{dn: {"old"}, ou: {"wifi"}}}
	if err = p.UpsertIdentitySource(ctx, src); err != nil {
		t.Fatal(err)
	}
	rec := GroupRecord{Name: "wifi", CreateOnly: true, ADChanges: []ADGroupChange{{Source: "ad", DN: dn, Linked: true}}}
	if err = p.UpsertGroup(ctx, "user", rec); err != nil {
		t.Fatal(err)
	}
	groups, err := p.ListGroups(ctx, "user")
	if err != nil || len(groups) != 1 || len(groups[0].ADGroups) != 1 || groups[0].ADGroups[0].Name != "Wireless, Staff" || groups[0].ADGroups[0].Path != "example.test / Office" {
		t.Fatalf("read links: %+v %v", groups, err)
	}
	if err = p.UpsertGroup(ctx, "user", rec); !errors.Is(err, ErrGroupExists) {
		t.Fatalf("duplicate create: %v", err)
	}
	src.ExpectedGroupMap = src.GroupMap
	if err = p.UpsertIdentitySource(ctx, src); !errors.Is(err, ErrGroupMapChanged) {
		t.Fatalf("stale source editor: %v", err)
	}
	rec.CreateOnly = false
	rec.Description = "must roll back"
	rec.ADChanges = []ADGroupChange{{Source: "ad", DN: dn}, {Source: "missing", DN: dn, Linked: true}}
	if err = p.UpsertGroup(ctx, "user", rec); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing source: %v", err)
	}
	groups, err = p.ListGroups(ctx, "user")
	if err != nil || groups[0].Description != "" || len(groups[0].ADGroups) != 1 {
		t.Fatalf("partial save: %+v %v", groups, err)
	}
	if err = p.DeleteGroup(ctx, "user", "wifi"); err != nil {
		t.Fatal(err)
	}
	var mapping map[string][]string
	if err = p.pool.QueryRow(ctx, "select group_map from identity_sources where name='ad'").Scan(&mapping); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(mapping[dn], []string{"old"}) || !slices.Equal(mapping[ou], []string{"wifi"}) {
		t.Fatalf("unrelated bindings changed: %v", mapping)
	}
}

func TestPGGroupHierarchy(t *testing.T) {
	pg, ctx := distTestStore(t)
	for _, kind := range []string{"user", "endpoint", "device"} {
		t.Run(kind, func(t *testing.T) {
			save := func(name, parent string) error {
				return pg.UpsertGroup(ctx, kind, GroupRecord{Name: name, Parent: parent})
			}
			check := func(err, want error) {
				t.Helper()
				if !errors.Is(err, want) {
					t.Fatalf("got %v, want %v", err, want)
				}
			}
			check(save("root", ""), nil)
			check(save("child", "root"), nil)
			check(save("leaf", "child"), nil)
			check(save("leaf", "missing"), ErrGroupParent)
			check(save("self", "self"), ErrGroupCycle)
			check(save("root", "leaf"), ErrGroupCycle)
			check(pg.DeleteGroup(ctx, kind, "root"), ErrGroupChildren)
			check(save("other", ""), nil)
			end := make(chan error, 2)
			go func() { end <- save("other", "root") }()
			go func() { end <- save("root", "other") }()
			a, b := <-end, <-end
			if (a == nil) == (b == nil) || !(errors.Is(a, ErrGroupCycle) || errors.Is(b, ErrGroupCycle)) {
				t.Fatalf("competing parents: %v %v", a, b)
			}
			table, _ := groupTable(kind)
			_, err := pg.pool.Exec(ctx, "INSERT INTO "+table+"(name,parent) VALUES ('legacy','absent'),('cycle-a','cycle-b'),('cycle-b','cycle-a')")
			check(err, nil)
			check(pg.DeleteGroup(ctx, kind, "absent"), ErrNotFound)
			check(pg.UpsertGroup(ctx, kind, GroupRecord{Name: "legacy", Parent: "absent", Description: "keep"}), nil)
			check(save("branch", "legacy"), ErrGroupParent)
			check(save("branch", "cycle-a"), ErrGroupCycle)
			check(save("legacy", ""), nil)
			check(save("branch", "legacy"), nil)
			check(save("child", ""), nil)
			check(pg.DeleteGroup(ctx, kind, "leaf"), nil)
		})
	}
}
