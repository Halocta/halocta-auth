package model

import (
	"slices"
	"time"
)

// PortalRecipient is included in the authenticated RADIUS envelope only.
type PortalRecipient struct {
	Source    string     `json:"source"`
	Principal string     `json:"principal"`
	Address   string     `json:"address"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// NodePortalFlows carries only the per-portal options that an older site
// would ignore or reject. The agent caches the complete envelope, so an
// upgraded reader can restore these without a configuration change.
type NodePortalFlows map[string]struct {
	Recipients          []PortalRecipient             `json:"recipients,omitempty"`
	DeviceAccess        map[string]PortalDeviceAccess `json:"device_access,omitempty"`
	SponsorNotification string                        `json:"sponsor_notification,omitempty"`
	LoginGroups         []string                      `json:"login_groups,omitempty"`
	Disabled            bool                          `json:"disabled,omitempty"`
	AccessUntil         *time.Time                    `json:"access_until,omitempty"`
	GuestMinutes        int                           `json:"guest_minutes,omitempty"`
	SignupMinutes       int                           `json:"signup_minutes,omitempty"`
	BYODMinutes         int                           `json:"byod_minutes,omitempty"`
}

// NodeView leaves old nodes a valid, conservative view of each workflow.
// In particular, an unknown login_groups field must never allow open login.
func (p *PortalSettings) NodeView() (*PortalSettings, NodePortalFlows) {
	if p == nil {
		return nil, nil
	}
	root := *p
	root.Portals = slices.Clone(p.Portals)
	flows := make(NodePortalFlows)
	adapt := func(v *PortalSettings) {
		const oldLimit = 1440
		restricted := v.Password && len(v.LoginGroups) != 0
		if len(v.DeviceAccess) == 0 && v.SponsorNotification == "" && !restricted && v.AccessUntil == nil && max(v.GuestMinutes, v.SignupMinutes, v.BYODMinutes) <= oldLimit {
			return
		}
		flow := flows[v.Path()]
		flow.Disabled, flow.AccessUntil = v.Disabled, v.AccessUntil
		flow.DeviceAccess, flow.SponsorNotification = v.DeviceAccess, v.SponsorNotification
		v.DeviceAccess, v.SponsorNotification = nil, ""
		if v.AccessUntil != nil || len(flow.DeviceAccess) > 0 {
			// Old sites cannot enforce an absolute deadline.
			v.Disabled, v.AccessUntil = true, nil
		}
		flow.GuestMinutes, flow.SignupMinutes, flow.BYODMinutes = v.GuestMinutes, v.SignupMinutes, v.BYODMinutes
		v.GuestMinutes = min(v.GuestMinutes, oldLimit)
		v.SignupMinutes = min(v.SignupMinutes, oldLimit)
		v.BYODMinutes = min(v.BYODMinutes, oldLimit)
		if restricted {
			flow.LoginGroups = v.LoginGroups
			v.Password, v.LoginGroups = false, nil
			if v.WithNetwork(root).validateMethods() != nil {
				// A password-only portal needs one method to pass old schema
				// checks. Keep the network assignment but disable the portal.
				v.Password, v.Disabled = true, true
			}
		}
		flows[v.Path()] = flow
	}
	adapt(&root)
	for i := range root.Portals {
		adapt(&root.Portals[i])
	}
	return &root, flows
}

// Restore applies the envelope only to the matching network assignments.
func (flows NodePortalFlows) Restore(root *PortalSettings) {
	if root == nil || len(flows) == 0 {
		return
	}
	restore := func(v *PortalSettings) {
		if flow, ok := flows[v.Path()]; ok {
			v.GuestMinutes, v.SignupMinutes, v.BYODMinutes = flow.GuestMinutes, flow.SignupMinutes, flow.BYODMinutes
			v.Disabled, v.AccessUntil = flow.Disabled, flow.AccessUntil
			v.DeviceAccess, v.SponsorNotification = flow.DeviceAccess, flow.SponsorNotification
			v.Recipients = flow.Recipients
			if len(flow.LoginGroups) > 0 {
				v.Password, v.LoginGroups = true, flow.LoginGroups
			}
		}
	}
	restore(root)
	for i := range root.Portals {
		restore(&root.Portals[i])
	}
}
