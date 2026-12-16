package model

import (
	"reflect"
	"testing"
)

func TestPortalFlowDurationBounds(t *testing.T) {
	for _, minutes := range []int{-1, 0, 1, 1440, 1441, 43200, 43201} {
		byod := PortalSettings{BYODMinutes: minutes}
		if minutes != 0 {
			byod.BYODGroup = "staff"
		}
		for _, p := range []PortalSettings{{GuestMinutes: minutes}, {SignupMinutes: minutes}, byod} {
			want := minutes >= 0 && minutes <= 43200
			if err := p.Validate(); (err == nil) != want {
				t.Fatalf("unexpected validation for %d minutes: %v", minutes, err)
			}
		}
	}
	if (PortalSettings{BYODGroup: "staff"}).Validate() == nil || (PortalSettings{PortalLimit: 1441}).Validate() == nil {
		t.Fatal("BYOD still requires a positive duration; the per-session portal cap remains one day")
	}
}

func TestPortalNodeViewPreservesSettings(t *testing.T) {
	p := &PortalSettings{Password: true, LoginGroups: []string{"staff"}, GatewayEnabled: true, GatewayGroup: "edge", Portals: []PortalSettings{
		{PortalPath: "off", PortalName: "Off", Password: true, LoginGroups: []string{"staff"}, Disabled: true},
		{PortalPath: "guests", PortalName: "Guests", LoginGroups: []string{"staff"}, GuestGroup: "guests", SignupMinutes: 10080},
	}}
	legacy, controls := p.NodeView()
	if legacy.Validate() != nil || !legacy.Disabled || len(legacy.LoginGroups) > 0 || !legacy.Portals[0].Disabled || p.Disabled || p.Portals[1].SignupMinutes != 10080 {
		t.Fatal("legacy snapshot failed to isolate or changed saved settings")
	}
	controls.Restore(legacy)
	if !reflect.DeepEqual(legacy, p) || legacy.Portals[1].Password || !legacy.Portals[0].Disabled {
		t.Fatal("restoring auth options re-enabled an inactive password method or portal")
	}
	base := &PortalSettings{Password: true, GuestMinutes: 1440}
	if unchanged, extra := base.NodeView(); !reflect.DeepEqual(unchanged, base) || len(extra) != 0 {
		t.Fatal("existing portal unexpectedly needs a new node")
	}
}
