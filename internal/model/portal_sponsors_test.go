package model

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestPortalSponsors(t *testing.T) {
	p := PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "guests"}
	if p.HasSponsors() || p.Validate() == nil {
		t.Fatal("a gateway without a login method cannot admit guests")
	}
	p.SponsorUsers = []string{"amy", "sam@example.com"}
	if !p.HasSponsors() || p.Validate() != nil || !p.AllowsSponsor("amy", nil, "local") {
		t.Fatal("a single local employee can approve without a sponsor group")
	}
	p.SponsorGroup = "staff"
	for _, tc := range []struct {
		name, source string
		groups       []string
		want         bool
	}{
		{"amy", "local", nil, true},
		{"AMY", "local", nil, false},
		{"amy", "ad", nil, false},
		{"amy", "admin", nil, false},
		{"amy", "", nil, false},
		{"bob", "local", []string{"staff"}, true},
		{"bob", "ad", []string{"staff"}, true},
		{"amy", "local", []string{"guests"}, false},
		{"bob", "ad", []string{"staff", "guests"}, false},
	} {
		if got := p.AllowsSponsor(tc.name, tc.groups, tc.source); got != tc.want {
			t.Errorf("%+v: got %v", tc, got)
		}
	}
	p.SponsorGroup = p.GuestGroup
	if p.Validate() == nil {
		t.Fatal("guest group cannot approve")
	}
	var old PortalSettings
	if err := json.Unmarshal([]byte(`{"enabled":true,"device_group":"edge","redirect_acl":"aa","preauth_acl":"bb","guest_group":"guests","sponsor_group":"staff"}`), &old); err != nil || old.Validate() != nil || !old.AllowsSponsor("bob", []string{"staff"}, "ad") {
		t.Fatal("existing group-only approval must still work")
	}
	old.SponsorGroup = ""
	old.SponsorUsers = []string{"amy"}
	if err := old.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPortalSponsorNames(t *testing.T) {
	p := PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "guests"}
	for _, invalid := range [][]string{{""}, {" amy"}, {"a/b"}, {"a\nb"}, {"bob", "bob"}} {
		p.SponsorUsers = invalid
		if p.Validate() == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
	p.SponsorUsers = nil
	for i := range 100 {
		p.SponsorUsers = append(p.SponsorUsers, fmt.Sprintf("user-%d", i))
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.SponsorUsers = append(p.SponsorUsers, "extra")
	if p.Validate() == nil {
		t.Fatal("accepted more than 100 approvers")
	}
}

func TestSponsorGuestExclusionsAcrossPortals(t *testing.T) {
	person := PortalSponsor{Source: "corp", Principal: "S-1-5-21-101"}
	root := PortalSettings{GuestGroup: "Visitors", Portals: []PortalSettings{
		{PortalPath: "office", GuestGroup: "office guests", SponsorGroup: "staff",
			SponsorUsers: []string{"amy"}, SponsorDirectory: []PortalSponsor{person}},
		{PortalPath: "training", GuestGroup: "trainees", Disabled: true},
	}}
	scope := root.WithSponsorScope()
	p := scope.ByPath("office")
	for _, group := range []string{" GUEST ", "Visitors", "OFFICE GUESTS", "trainees"} {
		groups := []string{"staff", group}
		if p.AllowsSponsor("bob", groups, "local") || p.AllowsSponsor("amy", groups, "local") ||
			p.AllowsSponsor("amy", groups, person.Source, person.Principal) {
			t.Errorf("group, local or directory grant overrode guest status for %q", group)
		}
	}
	if !p.AllowsSponsor("guest", []string{"staff"}, "local") || !p.AllowsSponsor("amy", []string{"Guest Services"}, "local") ||
		!p.AllowsSponsor("amy", nil, person.Source, person.Principal) || p.AllowsSponsor("amy", nil, "admin") {
		t.Fatal("guest checks changed unrelated identity or group grants")
	}
	if root.Portals[0].sponsorGuestGroups != nil {
		t.Fatal("the runtime scope modified the saved profile")
	}
}

func TestPortalSponsorDirectory(t *testing.T) {
	const sid = "S-1-5-21-100"
	person := PortalSponsor{Source: "corp", Principal: sid}
	p := PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", GuestGroup: "guests", SponsorDirectory: []PortalSponsor{person}}
	if !p.HasSponsors() || p.Validate() != nil || !p.AllowsSponsor("renamed", nil, "corp", sid) {
		t.Fatal("an imported directory employee can approve without a group or local user")
	}
	if p.AllowsSponsor("amy", nil, "corp") ||
		p.AllowsSponsor("amy", nil, "corp", "S-1-5-21-101") ||
		p.AllowsSponsor("amy", nil, "other", sid) ||
		p.AllowsSponsor("amy", nil, "local", sid) ||
		p.AllowsSponsor("amy", []string{"guests"}, "corp", sid) {
		t.Fatal("approval requires both the directory and SID, and excludes guests")
	}
	p.SponsorGroup = "employees"
	if !p.AllowsSponsor("bob", []string{"employees"}, "other") ||
		p.AllowsSponsor("amy", []string{"employees", "guests"}, "corp", sid) {
		t.Fatal("group authorization must remain independent and exclude guests")
	}
	for _, invalid := range [][]PortalSponsor{
		{person, person}, {{"", sid}}, {{"local", sid}}, {{" corp", sid}}, {{"a\nb", sid}},
		{{"corp", ""}}, {{"corp", "amy"}}, {{"corp", "S-1-5-01"}}, {{"corp", "S-1-5-4294967296"}},
	} {
		p.SponsorDirectory = invalid
		if p.Validate() == nil {
			t.Errorf("accepted %+v", invalid)
		}
	}
	p.SponsorDirectory = []PortalSponsor{person, {Source: "other", Principal: sid}}
	for i := range 98 {
		p.SponsorUsers = append(p.SponsorUsers, fmt.Sprintf("user-%d", i))
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	p.SponsorUsers = append(p.SponsorUsers, "extra")
	if p.Validate() == nil {
		t.Fatal("the 100-person limit must cover local and directory employees together")
	}
}
