package model

import (
	"encoding/json"
	"testing"
)

func TestSAMLRegistrationLifecycle(t *testing.T) {
	app := SSOApplication{ID: "fortigate", Name: "FortiGate", Protocol: "saml"}
	if err := app.Validate(); err != nil {
		t.Fatalf("draft requires partner details: %v", err)
	}
	app.Enabled = true
	if err := app.Validate(); err == nil {
		t.Fatal("enabled without a launch URL or SP metadata")
	}
	app.Launch = "https://service.example/"
	if err := app.Validate(); err == nil {
		t.Fatal("enabled without SP metadata")
	}
	sp := ManualSPSettings{Entity: "urn:example:firewall"}
	if raw, err := sp.Metadata(); err != nil || raw != "" {
		t.Fatalf("incomplete draft generated partner metadata: %v", err)
	}
	sp.ACS = "http://fw.example/acs"
	if _, err := sp.Metadata(); err == nil {
		t.Fatal("accepted HTTP ACS")
	}
	sp.ACS = "https://fw.example/acs?a=1&b=2"
	raw, err := sp.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	app.Metadata = raw
	app.Launch = ""
	if err := app.Validate(); err != nil {
		t.Fatalf("SP-initiated SAML must work without a portal URL: %v", err)
	}
	app.Launch = "http://service.example/"
	if err := app.Validate(); err == nil {
		t.Fatal("accepted non-HTTPS portal URL")
	}
	app.Launch = "https://service.example/"
	if err := app.Validate(); err != nil {
		t.Fatal(err)
	}
	md, err := ParseSAMLMetadata(raw, false)
	if err != nil || md.EntityID != sp.Entity || md.SPSSODescriptors[0].AssertionConsumerServices[0].Location != sp.ACS {
		t.Fatal("manual SP settings did not round trip", err)
	}
	sp.SigningCertificate = "not a public certificate"
	if _, err := sp.Metadata(); err == nil {
		t.Fatal("accepted invalid SP signing certificate")
	}
}

func TestLongRelayPathOnlyForSAML(t *testing.T) {
	app := SSOApplication{ID: "app", Name: "App", Protocol: "oidc", Launch: "https://app.example/", Redirects: []string{"https://app.example/callback"}}
	if err := app.Validate(); err != nil {
		t.Fatal(err)
	}
	app.AllowLongRelayPath = new(true)
	if err := app.Validate(); err == nil {
		t.Fatal("OIDC accepted SAML return path setting")
	}
	app.Protocol = "saml"
	app.Redirects = nil
	if err := app.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestSAMLRelayPathRegistrationRoundTrip(t *testing.T) {
	for _, setting := range []*bool{nil, new(true), new(false)} {
		app := SSOApplication{ID: "desk", Protocol: "saml", Name: "Desk", AllowLongRelayPath: setting}
		data, err := json.Marshal(app)
		if err != nil {
			t.Fatal(err)
		}
		var stored SSOApplication
		if err := json.Unmarshal(data, &stored); err != nil {
			t.Fatal(err)
		}
		got := stored.AllowLongRelayPath
		if (got == nil) != (setting == nil) || (got != nil && *got != *setting) {
			t.Fatalf("lost SAML return path setting in %s", data)
		}
	}
}
