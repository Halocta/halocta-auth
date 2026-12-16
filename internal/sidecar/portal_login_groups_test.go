package sidecar

import (
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"halocta/internal/identity/identitytest"
	"halocta/internal/model"
)

func TestPortalLoginGroupsByNetwork(t *testing.T) {
	l := gatewayLab(t)
	l.cfg.UserGroups = []model.UserGroup{{Name: "staff"}, {Name: "guests"}, {Name: "training"}}
	l.cfg.Portal.LoginGroups = []string{"guests"}
	l.cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Conference", PortalPath: "conference", SourceNetworks: []string{"198.51.100.128/25"},
		Password: true, LoginGroups: []string{"training", "staff"}, PortalLimit: 1,
	}}
	l.cfg.Policies[0].Match.UserGroups = nil // Both principals are allowed by policy.
	expiry := time.Now().Add(40 * time.Second)
	l.cfg.Users[0].ExpiresAt = &expiry
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	const staff = "method=password&username=alice&password=correct"
	const guest = "method=password&username=bob&password=correct"
	first, other := c.start("198.51.100.90"), c.start("198.51.100.180")
	c.request("POST", first, "", staff, 200)
	c.request("POST", other, "", guest, 200)
	c.request("POST", first, "", guest, 303)
	c.request("POST", other, "", staff, 303)
	s, ok := l.p.lookup(strings.TrimPrefix(other, "/portal/"))
	if !ok || s.actor != "alice" || s.state != "reauth" || s.expires.After(expiry) || time.Until(s.expires) < 35*time.Second {
		t.Fatal("gateway must cap the grant at the local account expiry")
	}
	// Replacing the group selection invalidates existing grants, even when
	// both groups are allowed by the same access rule.
	l.cfg.Portal.Portals[0].LoginGroups = []string{"guests"}
	if err := l.p.deps.Snap.Load(4, l.cfg); err != nil {
		t.Fatal(err)
	}
	if _, ok := l.p.lookup(s.token); ok {
		t.Fatal("a changed group restriction left the old gateway grant active")
	}
	c.request("POST", c.start("198.51.100.180"), "", staff, 200)
}

func TestPortalLoginGroupsCWA(t *testing.T) {
	for _, scenario := range []string{"allowed", "outside group", "unknown group", "disabled", "expired", "policy denied", "sponsor", "byod"} {
		t.Run(scenario, func(t *testing.T) {
			l := newPortalLab(t)
			p := l.cfg.Portal
			p.LoginGroups = []string{"training"}
			l.cfg.UserGroups = []model.UserGroup{{Name: "training"}}
			user := &l.cfg.Users[0]
			user.Groups = append(user.Groups, "training")
			expires := time.Now().Add(42 * time.Second)
			user.ExpiresAt = &expires
			method := "password"
			switch scenario {
			case "outside group":
				user.Groups = []string{"staff"}
			case "unknown group":
				l.cfg.UserGroups = nil
			case "disabled":
				user.Disabled = true
			case "expired":
				expires = time.Now().Add(-time.Second)
			case "policy denied":
				l.cfg.Policies[0].Allow = false
			case "sponsor", "byod":
				method = scenario
				user.Groups = []string{"staff"}
				p.BYODGroup, p.BYODMinutes = "staff", 43200
			}
			if err := l.p.deps.Snap.Load(2, l.cfg); err != nil {
				t.Fatal(err)
			}
			code, attrs := l.p.radius(t.Context(), l.request, l.cfg.Devices[0])
			if code != 200 || attrs["Filter-Id"] != "WEB" {
				t.Fatal(code, attrs)
			}
			token := strings.TrimPrefix(attrs["Cisco-AVPair"].(restReplyValues).Values[1], "url-redirect="+l.p.cfg.Origin+"/portal/")
			s, ok := l.p.lookup(token)
			if !ok {
				t.Fatal("expected a pending CWA ticket")
			}
			if method == "sponsor" {
				token = s.scan
			}
			w := l.form(token, l.p.cfg.Origin, url.Values{
				"method": {method}, "username": {"alice"}, "password": {"correct"}, "confirm_device": {"yes"},
			})
			code, attrs = l.p.radius(t.Context(), l.request, l.cfg.Devices[0])
			if scenario != "allowed" && method == "password" {
				if w.Code == 303 || l.commands != 0 || code != 200 || attrs["Filter-Id"] != "WEB" {
					t.Fatal("unexpected CWA authorization", w.Code, code, attrs)
				}
				return
			}
			if w.Code != 303 || l.commands != 1 || code != 200 {
				t.Fatal(w.Code, l.commands, code)
			}
			if method == "sponsor" {
				if attrs["Filter-Id"] != "guests" || attrs["Session-Timeout"] != "90" {
					t.Fatal("the approver's account restrictions affected the guest", attrs)
				}
				return
			}
			seconds, err := strconv.Atoi(attrs["Session-Timeout"].(string))
			if err != nil || seconds < 37 || seconds > 42 || attrs["Filter-Id"] != "staff" {
				t.Fatal("CWA must preserve the actual user's group and cap access at account expiry", attrs)
			}
			if method == "password" {
				// Re-evaluation checks current membership even for a previously authenticated identity.
				stale, _ := l.p.lookup(token)
				stale.actor, stale.subject = "bob", "bob"
				if _, _, err := l.p.grant(t.Context(), l.p.deps.Snap.Get(), &stale); err == nil {
					t.Fatal("a previously verified password bypassed the login group at reauthorization")
				}
			}
		})
	}
}

func TestPortalLoginGroupsExcludeExternalNamesakes(t *testing.T) {
	l := gatewayLab(t)
	l.cfg.UserGroups = []model.UserGroup{{Name: "staff"}}
	l.cfg.IdentitySources = []model.IdentitySource{identitytest.SponsorAD(t)}
	l.cfg.Site = &model.SiteSettings{Identity: &model.SiteIdentity{Chain: []string{"corp"}}}
	l.cfg.Policies[0].Match.UserGroups = []string{"staff"}
	l.cfg.Portal.Portals = []model.PortalSettings{{
		PortalName: "Restricted", PortalPath: "restricted", SourceNetworks: []string{"198.51.100.128/25"},
		Password: true, LoginGroups: []string{"staff"},
	}}
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	const directory = "method=password&username=ray&password=" + identitytest.SponsorPassword
	c.request("POST", c.start("198.51.100.70"), "", directory, 303)
	restricted := c.start("198.51.100.170")
	c.request("POST", restricted, "", directory, 200)
	c.request("POST", restricted, "", "method=password&username=alice&password=correct", 200)
	if s, ok := l.p.lookup(strings.TrimPrefix(restricted, "/portal/")); !ok || s.state != "pending" {
		t.Fatal("a mapped directory group or a local account outside the site's chain was allowed")
	}
}

func TestPortalLoginGroupsLegacyNodes(t *testing.T) {
	l := gatewayLab(t)
	cutoff := time.Now().Add(time.Hour)
	l.cfg.UserGroups = []model.UserGroup{{Name: "staff"}}
	l.cfg.Portal.Portals = []model.PortalSettings{
		{PortalName: "Restricted", PortalPath: "restricted", SourceNetworks: []string{"198.51.100.128/25"}, Password: true, LoginGroups: []string{"staff"}},
		{PortalName: "Staff", PortalPath: "staff", PortalDevices: []string{"switch"}, Password: true, LoginGroups: []string{"staff"}},
		{PortalName: "Event", PortalPath: "event", SourceNetworks: []string{"198.51.100.0/26"}, Password: true, AccessUntil: &cutoff},
	}
	legacy, _ := l.cfg.Portal.NodeView()
	l.cfg.Portal = legacy
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	// A disabled assignment must not fall through to the unrestricted parent.
	c := gatewayTestClient{t, l}
	c.request("POST", "/portal/api/gateways/branch/sessions", portalTestGatewayKey, `{"ip":"198.51.100.170","mac":"02:01:02:03:04:05"}`, 403)
	c.request("POST", "/portal/api/gateways/branch/sessions", portalTestGatewayKey, `{"ip":"198.51.100.60","mac":"02:01:02:03:04:05"}`, 403)
	if code, _ := l.p.radius(t.Context(), l.request, l.cfg.Devices[0]); code != 403 {
		t.Fatal("legacy CWA fell back to the unrestricted default portal")
	}
	c.start("198.51.100.70")
}

func TestPortalMultiDayLimits(t *testing.T) {
	now := time.Now()
	deadline := now.Add(49*time.Hour + 25*time.Second)
	settings := &model.PortalSettings{GuestMinutes: 43200, SignupMinutes: 43200, BYODMinutes: 43200}
	for _, tc := range []struct {
		method  string
		seconds int
	}{
		{"sponsor", 30 * 86400}, {"self-register", 30 * 86400}, {"byod", 30 * 86400},
		{"signup", 49*3600 + 25}, {"signup-login", 49*3600 + 25},
	} {
		t.Run(tc.method, func(t *testing.T) {
			s := portalSession{method: tc.method, signupExpiry: deadline}
			limits := *settings
			if secs, err := s.timeout(nil, &limits, now); err != nil || secs != tc.seconds {
				t.Fatal("duration", secs, err)
			}
			limits.PortalLimit = 1440
			if secs, err := s.timeout(nil, &limits, now); err != nil || secs != 86400 {
				t.Fatal("portal cap", secs, err)
			}
			if secs, err := s.timeout(authResponse{"Session-Timeout": "90"}, &limits, now); err != nil || secs != 90 {
				t.Fatal("policy cap", secs, err)
			}
		})
	}
	for _, s := range []portalSession{{method: "password", accountExpiry: &now}, {method: "byod", accountExpiry: &now}, {method: "signup-login", signupExpiry: now}} {
		if _, err := s.timeout(nil, settings, now); err == nil {
			t.Fatalf("allowed expired account for %s", s.method)
		}
	}
}

func TestPortalMultiDayGatewayRegistration(t *testing.T) {
	l := gatewayLab(t)
	l.cfg.Portal.GuestRegistration, l.cfg.Portal.GuestMinutes = "self", 43200
	l.cfg.Portal.SponsorGroup = ""
	l.cfg.Policies[0].Outputs.Radius.SessionTimeout = ""
	if err := l.p.deps.Snap.Load(3, l.cfg); err != nil {
		t.Fatal(err)
	}
	c := gatewayTestClient{t, l}
	path := c.start("198.51.100.60")
	c.request("POST", path, "", "method=self-register&applicant=Visitor", 303)
	s, ok := l.p.lookup(strings.TrimPrefix(path, "/portal/"))
	if left := time.Until(s.expires); !ok || left > 30*24*time.Hour || left < 30*24*time.Hour-2*time.Second {
		t.Fatalf("expected a 30 day gateway grant, got %v", left)
	}
}
