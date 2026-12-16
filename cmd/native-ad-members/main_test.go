package main

import (
	"strings"
	"testing"

	"halocta/internal/model"
)

func TestMembersIsolateTrustAndKeepItAcrossReleases(t *testing.T) {
	route := model.RadiusDomain{Source: "directory", Domain: "LAB", Realm: "lab.test", Join: "lab"}
	routes := []model.RadiusDomain{route}
	build := func(release, node string) service {
		t.Helper()
		u, err := desiredUnits("/opt/halocta-site/"+strings.Repeat(release, 64), node, routes)
		if err != nil {
			t.Fatal(err)
		}
		return u[prefix+"lab.service"]
	}
	first := build("a", "https://control/node-1")
	second := build("b", "https://control/node-1")
	other := build("a", "https://control/node-2")
	if first.socketDir != "/run/halocta-native-members/lab" || first.stateDir != second.stateDir || first.stateDir == other.stateDir {
		t.Fatal("member did not preserve and isolate its machine trust")
	}
	routes[0].Join = "../invalid"
	if _, err := desiredUnits("/opt/halocta-site/"+strings.Repeat("a", 64), "node", routes); err == nil {
		t.Fatal("accepted unsafe join point")
	}
}
