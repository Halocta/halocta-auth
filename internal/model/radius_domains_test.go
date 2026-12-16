package model

import "testing"

func TestRadiusDomainSelection(t *testing.T) {
	east := RadiusDomain{Domain: "EAST", Realm: "east.test", Source: "east AD", Join: "east"}
	west := RadiusDomain{Domain: "WEST", Realm: "west.test", Source: "west AD", Join: "west", Default: true}
	routes := []RadiusDomain{east, west}
	for _, tc := range []struct{ login, source, wire string }{
		{`eAsT\alex`, east.Source, "alex"}, {"Alex@WEST.test", west.Source, "Alex@WEST.test"}, {"alex", west.Source, "alex"},
		{`typo\alex`, "", ""}, {"alex@typo.test", "", ""}, {`EAST\alex@west.test`, "", ""}, {`EAST\x\y`, "", ""},
		{"@west.test", "", ""}, {"alex@", "", ""}, {"alex@home@west.test", "", ""},
	} {
		got, wire, ok := RouteRadiusName(routes, tc.login)
		if got.Source != tc.source || wire != tc.wire || ok != (tc.source != "") {
			t.Errorf("%q: got %q %q %v", tc.login, got.Source, wire, ok)
		}
	}
	if _, _, ok := RouteRadiusName(routes[:1], "alex"); ok {
		t.Fatal("unqualified login without a default")
	}
	for _, change := range []func(*RadiusDomain){
		func(r *RadiusDomain) { r.Realm = "eAst.test" }, func(r *RadiusDomain) { r.Domain = "east" },
		func(r *RadiusDomain) { r.Join = "../west" }, func(r *RadiusDomain) { r.Realm = "west..test" },
	} {
		r := west
		change(&r)
		if ValidateRadiusDomains([]RadiusDomain{east, r}) == nil {
			t.Fatalf("accepted invalid route: %+v", r)
		}
	}
	east.Default = true
	if ValidateRadiusDomains([]RadiusDomain{east, west}) == nil {
		t.Fatal("accepted two default domains")
	}
	east.Default = false
	west.Join = east.Join
	if err := ValidateRadiusDomains([]RadiusDomain{east, west}); err != nil {
		t.Fatalf("shared trusted join: %v", err)
	}
}
