package policy

import (
	"encoding/json"
	"slices"
	"testing"

	"halocta/internal/model"
)

func TestADGroupSourceIsolationAndSiteCompatibility(t *testing.T) {
	const dn = "CN=Staff,DC=example"
	a := model.ADGroupRef{Source: "HQ", DN: dn}
	b := model.ADGroupRef{Source: "Branch", DN: dn}
	rule := model.Condition{Field: "ad_groups", ADGroups: []model.ADGroupRef{a}}
	cfg := model.Config{IdentitySources: []model.IdentitySource{
		{Name: "HQ", Type: "ad", GroupMap: map[string][]string{dn: {"legacy"}}},
		{Name: "Branch", Type: "ad", GroupMap: map[string][]string{dn: {"legacy"}}}},
		Policies: []model.Policy{{Name: "staff", Enabled: true, Allow: true, Match: model.Match{Rules: []model.Condition{rule}}}}}
	engine := New(cfg.Policies, Refs{})
	if !engine.Evaluate(Request{ADGroups: []model.ADGroupRef{a}}).Allowed || engine.Evaluate(Request{ADGroups: []model.ADGroupRef{b}}).Allowed {
		t.Fatal("source not respected")
	}
	runtime := RuntimeADGroups(cfg)
	raw, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	var wire model.Config
	if err = json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	engine = New(wire.Policies, Refs{})
	for _, proto := range []string{"radius", "tacacs"} {
		for _, src := range wire.IdentitySources {
			if engine.Evaluate(Request{Protocol: proto, UserGroups: src.GroupMap[dn]}).Allowed != (src.Name == "HQ") {
				t.Fatal("wrong directory grant", proto, src.Name)
			}
		}
	}
	if !slices.Equal(cfg.IdentitySources[0].GroupMap[dn], []string{"legacy"}) || cfg.Policies[0].Match.Rules[0].Field != "ad_groups" {
		t.Fatal("modified stored configuration")
	}
	if engine.Evaluate(Request{UserGroups: []string{"Staff", dn, "legacy"}}).Allowed {
		t.Fatal("platform group matched direct directory rule")
	}
}
