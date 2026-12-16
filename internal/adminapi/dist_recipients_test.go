package adminapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"halocta/internal/model"
	"halocta/internal/policy"
	"halocta/internal/sitenode"
	"halocta/internal/snapshot"
	"halocta/internal/store"
)

type recipientDistStore struct {
	*distMem
	addresses []model.PortalRecipient
	lookups   chan model.PortalSettings
}

func (s *recipientDistStore) PortalRecipients(_ context.Context, p model.PortalSettings) ([]model.PortalRecipient, error) {
	s.lookups <- p
	// Deliberately ignore the requested filters. The node envelope must
	// enforce the boundary even when a provider returns extra records.
	return s.addresses, nil
}

func TestNodeReviewerAddressesFollowSiteChain(t *testing.T) {
	const sid = "S-1-5-21-1-2-3-1001"
	const disabledSID = "S-1-5-21-1-2-3-1002"
	cfg := model.Config{
		Users: []model.User{
			{Username: "alice", Email: "alice@example.org"},
			{Username: "disabled", Disabled: true},
			{Username: "guest", Groups: []string{"guests"}},
		},
		IdentitySources: []model.IdentitySource{{Name: "east", Type: "ad"}, {Name: "west", Type: "ad"}, {Name: "ldap", Type: "ldap"}},
		DirectoryUsers:  []model.DirectoryUser{{Source: "east", Principal: disabledSID, Disabled: true, EmailManual: true, Email: "private@example.org"}},
		Portal: &model.PortalSettings{
			GatewayEnabled: true, GuestRegistration: "approval", SponsorNotification: "email", GuestGroup: "guests",
			SponsorUsers:     []string{"alice", "disabled", "guest"},
			SponsorDirectory: []model.PortalSponsor{{Source: "east", Principal: sid}, {Source: "east", Principal: disabledSID}, {Source: "west", Principal: sid}, {Source: "ldap", Principal: sid}},
			Portals: []model.PortalSettings{
				{PortalPath: "closed", Disabled: true, GuestRegistration: "approval", SponsorNotification: "email", SponsorUsers: []string{"alice"}},
				{PortalPath: "other", SponsorUsers: []string{"alice"}},
			},
		},
	}
	for _, tc := range []struct {
		name, services, settings string
		want                     []string
	}{
		{"site AD only", "radius", `{"identity":{"chain":["west"]}}`, []string{"west"}},
		{"local only", "radius", `{"identity":{"chain":["local"]}}`, []string{"local"}},
		{"combined", "radius", `{"identity":{"chain":["local","east"]}}`, []string{"local", "east"}},
		{"fallback without a selected chain", "radius", `{}`, []string{"local", "east", "west"}},
		{"missing site directory", "radius", `{"identity":{"chain":["absent"]}}`, nil},
		{"regular LDAP", "radius", `{"identity":{"chain":["ldap"]}}`, nil},
		{"non-RADIUS node", "tacacs", `{}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node := store.Node{ID: "one", Site: "branch", Enrolled: true, Services: []string{tc.services}}
			mem := &distMem{memStore: newMemStore(t), sites: map[string]store.Site{"branch": {Name: "branch", Settings: json.RawMessage(tc.settings)}},
				nodes: map[string]*distMemNode{"one": {Node: node, tokenHash: tokenHash("qa-token")}}}
			mem.cfg = cfg
			db := &recipientDistStore{distMem: mem, lookups: make(chan model.PortalSettings, 4), addresses: []model.PortalRecipient{
				{Source: "local", Principal: "alice", Address: "alice@example.org"},
				{Source: "east", Principal: sid, Address: "east@example.org"},
				{Source: "west", Principal: sid, Address: "west@example.org"},
				{Source: "local", Principal: "disabled", Address: "disabled@example.org"},
				{Source: "local", Principal: "guest", Address: "guest@example.org"},
				{Source: "local", Principal: "stranger", Address: "stranger@example.org"},
				{Source: "east", Principal: disabledSID, Address: "private@example.org"},
				{Source: "ldap", Principal: sid, Address: "ldap@example.org"},
			}}
			ts := httptest.NewServer(NewServer(db, time.Hour, nil).Handler())
			defer ts.Close()
			code, raw := call(t, ts, http.MethodGet, "/v1/node/config?wait=0", "qa-token", "")
			if code != 200 {
				t.Fatalf("snapshot: %d %s", code, raw)
			}
			var env nodeSnapshot
			if err := json.Unmarshal([]byte(raw), &env); err != nil {
				t.Fatal(err)
			}
			var got []string
			for key, flow := range env.PortalFlows {
				for _, r := range flow.Recipients {
					if key != "default" {
						t.Fatal("notification sent to unrelated portal")
					}
					got = append(got, r.Source)
				}
			}
			if !slices.Equal(got, tc.want) || strings.Count(raw, "@example.org") != len(tc.want) ||
				strings.Contains(raw, `"email_manual"`) {
				t.Fatalf("got %v, want %v, private fields outside approved flow", got, tc.want)
			}
			if len(tc.want) == 0 {
				if len(db.lookups) != 0 {
					t.Fatal("queried addresses without any approved reviewers")
				}
			} else {
				if len(db.lookups) != 1 {
					t.Fatalf("%d address queries", len(db.lookups))
				}
				profile := <-db.lookups
				if len(profile.SponsorUsers)+len(profile.SponsorDirectory) != len(tc.want) || len(profile.Portals) != 0 {
					t.Fatalf("provider received excess principals: %+v %+v", profile.SponsorUsers, profile.SponsorDirectory)
				}
			}
			if cfg.Users[0].Email == "" || cfg.DirectoryUsers[0].Email == "" || !cfg.DirectoryUsers[0].EmailManual ||
				len(cfg.Portal.SponsorDirectory) != 4 || len(cfg.Portal.SponsorUsers) != 3 {
				t.Fatal("mutated original config")
			}
		})
	}
}

// A node agent persists the exact management response, not a re-encoded
// Config. Replay one such response through both views of the wire format.
func TestNodePortalCompatibilityReplay(t *testing.T) {
	_, mem := newDistServer(t)
	mem.sites["branch"] = store.Site{Name: "branch", Settings: json.RawMessage(`{"identity":{"chain":["local"]}}`)}
	mem.nodes["one"] = &distMemNode{Node: store.Node{ID: "one", Site: "branch", Services: []string{"radius"}, Enrolled: true}, tokenHash: tokenHash("qa-token")}
	group := model.PortalDeviceAccess{EndpointGroup: "approved", Minutes: 1800, RememberMinutes: 720}
	mem.cfg = model.Config{
		Users:          []model.User{{Username: "alice", Groups: []string{"staff"}, Email: "alice@example.org"}},
		UserGroups:     []model.UserGroup{{Name: "staff"}},
		EndpointGroups: []model.EndpointGroup{{Name: "approved"}},
		Portal: &model.PortalSettings{GatewayEnabled: true, GatewayGroup: "edge", Password: true, Portals: []model.PortalSettings{{
			PortalName: "Visitors", PortalPath: "visitors", SourceNetworks: []string{"198.51.100.0/25"},
			GuestRegistration: "approval", SponsorNotification: "email", SponsorUsers: []string{"alice"}, GuestGroup: "guest", GuestMinutes: 1800,
			DeviceAccess: map[string]model.PortalDeviceAccess{"registration": group},
		}}},
		Policies: []model.Policy{
			{Name: "guest-device", Enabled: true, Allow: true, Priority: 1, Match: model.Match{
				Protocol: "radius", UserGroups: []string{"guest"}, EndpointGroups: []string{"approved"},
			}, Outputs: model.Outputs{AccessType: "portal"}},
			{Name: "unqualified-guest", Enabled: true, Priority: 2, Match: model.Match{Protocol: "radius", UserGroups: []string{"guest"}}},
			{Name: "fallback", Enabled: true, Allow: true, Priority: 3},
		},
	}
	db := &recipientDistStore{distMem: mem, lookups: make(chan model.PortalSettings, 1), addresses: []model.PortalRecipient{{Source: "local", Principal: "alice", Address: "alice@example.org"}}}
	api := httptest.NewServer(NewServer(db, time.Hour, nil).Handler())
	defer api.Close()
	code, raw := call(t, api, http.MethodGet, "/v1/node/config?wait=0", "qa-token", "")
	if code != 200 {
		t.Fatalf("snapshot %d %s", code, raw)
	}
	// Last-generation readers ignore the separate extension fields.
	var old struct {
		Version int64        `json:"version"`
		Config  model.Config `json:"config"`
	}
	if err := json.Unmarshal([]byte(raw), &old); err != nil {
		t.Fatal(err)
	}
	legacy, err := snapshot.Build(old.Version, old.Config)
	if err != nil {
		t.Fatalf("legacy config rejected: %v", err)
	}
	profile := legacy.Portal.ForNetwork("gateway", "", "198.51.100.8")
	if profile == nil || profile.Path() != "visitors" || !profile.Disabled || len(profile.DeviceAccess) != 0 || profile.GuestMinutes > 1440 ||
		profile.SponsorNotification != "" || len(legacy.Policies.Skipped) > 0 || old.Config.Policies[0].Match.UsesEndpointGroups() {
		t.Fatal("legacy node missed its fail-closed portal or policy projection")
	}
	if legacy.Portal.ForNetwork("gateway", "", "198.51.100.180").Disabled {
		t.Fatal("unrelated portal disabled")
	}
	visitor := policy.Request{Protocol: "radius", UserGroups: []string{"guest"}}
	if result := legacy.Policies.Evaluate(visitor); result.Allowed || result.PolicyName != "guest-device" {
		t.Fatal("legacy allow widened or skipped")
	}
	if !legacy.Policies.Evaluate(policy.Request{Protocol: "tacacs", UserGroups: []string{"guest"}}).Allowed {
		t.Fatal("RADIUS scope affected TACACS+")
	}
	// Simulate the agent's local readback using the unchanged response.
	cache := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, raw) }))
	defer cache.Close()
	source := sitenode.NewSource(cache.URL)
	current, v, err := source.LoadConfig(t.Context())
	if err != nil || v != old.Version || source.NodeID() != "one" {
		t.Fatal("agent replay failed", err)
	}
	snap, err := snapshot.Build(v, current)
	if err != nil {
		t.Fatal(err)
	}
	profile = snap.Portal.ForNetwork("gateway", "", "198.51.100.8")
	if profile == nil || profile.Disabled || profile.DeviceAccess["registration"] != group || profile.GuestMinutes != 1800 ||
		profile.SponsorNotification != "email" || !slices.Equal(profile.Recipients, db.addresses) || len(snap.Portal.Recipients) != 0 {
		t.Fatal("modern node did not recover the scoped workflow")
	}
	if result := snap.Policies.Evaluate(visitor); result.Allowed || result.PolicyName != "unqualified-guest" {
		t.Fatal("user group alone matched endpoint")
	}
	visitor.EndpointGroups = []string{"approved"}
	if result := snap.Policies.Evaluate(visitor); !result.Allowed || result.PolicyName != "guest-device" || result.Outputs.AccessType != "portal" {
		t.Fatal("endpoint rule lost on node")
	}
	encoded, err := json.Marshal(current)
	if err != nil || strings.Contains(string(encoded), "alice@example.org") || strings.Count(raw, "alice@example.org") != 1 {
		t.Fatal("recipient leaked outside extension")
	}
}
