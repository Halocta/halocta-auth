package sidecar

import (
	"io"
	"log/slog"
	"testing"

	"halocta/internal/identity"
	"halocta/internal/model"
	"halocta/internal/snapshot"
)

func TestMABExplicitEndpointGroups(t *testing.T) {
	secret, _ := identity.HashWith(fastParams, "password")
	groups := []string{"approved"}
	cfg := model.Config{
		Users: []model.User{{Username: "visitor", Hash: secret, Groups: groups}},
		Endpoints: []model.Endpoint{
			{MAC: "00:00:00:00:00:01", Groups: groups, Enabled: true},
			{MAC: "00:00:00:00:00:02", Groups: groups, Enabled: false},
			{MAC: "00:00:00:00:00:03", Enabled: true},
		},
		Policies: []model.Policy{{Name: "devices", Enabled: true, Allow: true, Match: model.Match{EndpointGroups: groups, Protocol: "radius"}}},
	}
	mgr := &snapshot.Manager{}
	if err := mgr.Load(1, cfg); err != nil {
		t.Fatal(err)
	}
	h := Handler(Deps{Snap: mgr, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	auth := func(id string, want int) {
		t.Helper()
		code, body := post(t, h, "/v1/auth", `{"nas_ip":"192.0.2.1","username":"`+id+`","method":"pap","password":"password"}`)
		if code != want {
			t.Fatalf("%s: %d %s", id, code, body)
		}
	}
	auth("00:00:00:00:00:01", 200)
	auth("00:00:00:00:00:02", 403)
	auth("00:00:00:00:00:03", 403)
	auth("00:00:00:00:00:04", 403)
	auth("visitor", 403)
	cfg.Policies[0].Match = model.Match{UserGroups: groups, Protocol: "radius"}
	if err := mgr.Load(2, cfg); err != nil {
		t.Fatal(err)
	}
	auth("00:00:00:00:00:01", 200)
	auth("visitor", 200)
}
