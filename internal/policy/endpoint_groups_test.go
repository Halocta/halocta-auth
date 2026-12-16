package policy

import (
	"encoding/json"
	"slices"
	"testing"

	"halocta/internal/model"
)

func TestEndpointGroupMembershipIsExplicitAndIndependent(t *testing.T) {
	m := model.Match{
		Protocol: "radius", UserGroups: []string{"shared"},
		EndpointGroups: []string{"approved", "shared"},
	}
	engine := New([]model.Policy{{Name: "both", Enabled: true, Allow: true, Match: m}}, Refs{})
	if len(engine.Skipped) != 0 {
		t.Fatal(engine.Skipped)
	}
	req := Request{Protocol: "radius", Username: "guest", UserGroups: []string{"shared"}, DeviceGroups: []string{"approved"}}
	if got := engine.Evaluate(req); got.Allowed || len(got.Chain) != 1 || got.Chain[0].Reason != "终端组不匹配" {
		t.Fatalf("user/NAS groups matched an endpoint condition: %+v", got)
	}
	req.EndpointGroups = []string{"other", "approved"}
	if got := engine.Evaluate(req); !got.Allowed {
		t.Fatalf("explicit endpoint not matched: %+v", got)
	}
	req.EndpointGroups = []string{"shared"}
	req.UserGroups = nil
	if got := engine.Evaluate(req); got.Allowed || got.Chain[0].Reason != "用户组不匹配" {
		t.Fatalf("endpoint membership became a user group: %+v", got)
	}
	req.UserGroups = []string{"shared"}
	if !engine.Evaluate(req).Allowed {
		t.Fatal("independent same-name group memberships should both hold")
	}
	req.EndpointGroups = nil
	if engine.Evaluate(req).Allowed {
		t.Fatal("the last membership survived into another request")
	}
}

func TestNodeEndpointPoliciesPreserveDenyCoverage(t *testing.T) {
	// Mixed flat and explicit conditions, including OR outside the protocol
	// test. Rule numbering must survive expansion for a legacy node.
	for _, allow := range []bool{true, false} {
		m := model.Match{UserGroups: []string{"visitors"}, Protocol: "radius", EndpointGroups: []string{"approved"},
			Rules: []model.Condition{
				{Field: "ssid", Values: []string{"office"}},
				{Field: "endpoint_groups", Values: []string{"loan"}},
				{Field: "usernames", Values: []string{"breakglass"}},
			}, Logic: "(1 and 2 and (3 or 5) and 4) or 6"}
		cfg := model.Config{Policies: []model.Policy{
			{Name: "restricted", Enabled: true, Priority: 1, Match: m, Allow: allow, Outputs: model.Outputs{AccessType: "portal"}},
			{Name: "later", Enabled: true, Priority: 2, Allow: true},
		}}
		before, _ := json.Marshal(cfg.Policies)
		modern := cfg.NodeEndpointPolicies()
		after, _ := json.Marshal(modern)
		if !slices.Equal(before, after) || len(cfg.Policies) != 2 || cfg.Policies[0].Match.UsesEndpointGroups() ||
			cfg.Policies[0].Allow || cfg.Policies[0].Outputs.AccessType != "" || !cfg.Policies[1].Allow {
			t.Fatalf("unsafe legacy projection: %+v", cfg.Policies)
		}
		if cfg.NodeEndpointPolicies() != nil {
			t.Fatal("non-endpoint rules should not add a second policy set")
		}
		newEngine, oldEngine := New(modern, Refs{}), New(cfg.Policies, Refs{})
		if len(newEngine.Skipped)+len(oldEngine.Skipped) != 0 {
			t.Fatalf("skipped: %v %v", newEngine.Skipped, oldEngine.Skipped)
		}
		for mask := 0; mask < 64; mask++ {
			req := Request{Protocol: "radius"}
			if mask&1 != 0 {
				req.Protocol = "tacacs"
			}
			if mask&2 != 0 {
				req.UserGroups = []string{"visitors"}
			}
			if mask&4 != 0 {
				req.SSID = "office"
			}
			if mask&8 != 0 {
				req.EndpointGroups = []string{"approved"}
			}
			if mask&16 != 0 {
				req.EndpointGroups = append(req.EndpointGroups, "loan")
			}
			if mask&32 != 0 {
				req.Username = "breakglass"
			}
			got, legacy := newEngine.Evaluate(req), oldEngine.Evaluate(req)
			base := req.Protocol == "radius" && (req.Username == "breakglass" || len(req.UserGroups) > 0 && req.SSID == "office")
			match := base && (req.Username == "breakglass" || len(req.EndpointGroups) > 0)
			if (got.PolicyName == "restricted") != match || got.Allowed != (allow || !match) ||
				(legacy.PolicyName == "restricted") != base || legacy.Allowed == base {
				t.Fatalf("mask %d, allow %v: modern=%+v legacy=%+v", mask, allow, got, legacy)
			}
		}
	}
}
