package sidecar

import (
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"halocta/internal/model"
	"halocta/internal/snapshot"
)

// The sender selects the dictionary. Never infer a vendor from a policy name,
// a client MAC's manufacturer, or NAS-IP-Address supplied by a different NAS.
func senderVendor(r authRequest, snap *snapshot.Snapshot) string {
	sender := r.SenderIP
	if sender == "" {
		sender = r.ControllerIP
	}
	d, _, _ := snap.DeviceByIP(sender)
	return strings.ToLower(d.Vendor)
}

// Return only known labels, not arbitrary vendor strings. Values of Cisco's
// 150 (authentication) and 151 (accounting) deliberately have separate maps.
func classifyAccess(vendor string, r authRequest, e model.RadiusEndpointInfo, accounting bool) (string, string) {
	var kind, proof string
	switch vendor {
	case "fortinet", "fortigate":
		info := strings.ToLower(radiusText(r.ConnectHex))
		kind = map[string]string{
			"vpn-ssl": "vpn-ssl", "vpn-ipsec": "vpn-ikev1", "vpn-ikev2": "vpn-ikev2",
			"web-auth": "portal", "admin-login": "management", "test": "test",
		}[info]
		if kind != "" {
			proof = "Connect-Info=" + info
		}
	case "cisco", "cisco-asa", "cisco-ftd":
		if accounting {
			kind = map[string]string{"1": "vpn-ssl", "2": "vpn-ikev2", "3": "vpn-ssl", "5": "vpn-ikev1"}[r.ASASession]
			proof = "ASA-SessionType=" + r.ASASession
		} else {
			kind = map[string]string{"1": "vpn-ikev1", "2": "vpn-ssl", "3": "vpn-ssl", "5": "vpn-l2tp", "6": "vpn-ikev2"}[r.ASAClient]
			proof = "ASA-ClientType=" + r.ASAClient
		}
	case "huawei", "huawei-vrp":
		// Type 8 means tunnel, which by itself does not identify a VPN.
		kind = map[string]string{"2": "portal", "6": "wireless", "7": "management"}[r.HuaweiAuth]
		proof = "Huawei-Auth-Type=" + r.HuaweiAuth
	}
	switch strings.ToLower(r.Service) {
	case "administrative-user", "nas-prompt-user", "6", "7":
		if kind == "" {
			kind, proof = "management", "Service-Type"
		} else if kind != "management" && kind != "test" {
			return "unknown", "conflict"
		}
	}
	if kind == "" {
		switch strings.ToLower(r.TunnelType) {
		case "1", "pptp":
			kind, proof = "vpn-pptp", "Tunnel-Type=PPTP"
		case "3", "l2tp":
			kind, proof = "vpn-l2tp", "Tunnel-Type=L2TP"
		}
	}
	port := strings.ToLower(e.PortType)
	wifi := port == "wireless-802.11" || port == "19" || e.SSID != ""
	wired := port == "ethernet" || port == "15"
	if model.MatchAccessType(kind, "vpn") && (wifi || wired) {
		return "unknown", "conflict"
	}
	if kind != "" {
		return kind, proof
	}
	if r.Method == "mab" || (r.Method == "pap" && r.State == "" && snapshot.IsMAC(r.Username)) {
		return "mab", "MAB"
	}
	switch {
	case wifi && wired:
		return "unknown", "conflict"
	case e.SSID != "":
		switch {
		case r.ArubaSSIDHex != "":
			return "wireless", "Aruba-Essid-Name"
		case r.SSIDHex != "":
			return "wireless", "Fortinet-SSID"
		default:
			return "wireless", "Called-Station-Id"
		}
	case wifi:
		return "wireless", "NAS-Port-Type=Wireless-802.11"
	case wired:
		return "wired", "NAS-Port-Type=Ethernet"
	case (vendor == "huawei" || vendor == "huawei-vrp") && r.HuaweiAuth == "3":
		return "dot1x", "Huawei-Auth-Type=3"
	}
	// Missing evidence on an interim update must not erase the Start.
	return "", ""
}

// Apply a policy's reporting label once, after evaluating the request. Keep
// the original input for replay, diagnostics, and the PAP challenge binding.
func reportedEndpoint(e *model.RadiusEndpointInfo, policy, assigned string) *model.RadiusEndpointInfo {
	if assigned == "" || policy == "" || !model.ValidPolicyAccessType(assigned) {
		return e
	}
	var info model.RadiusEndpointInfo
	if e != nil {
		info = *e
	}
	info.AccessPolicy = policy
	info.ObservedAccessType = info.AccessType
	info.AccessType = model.ReportedAccessType(info.AccessType, assigned)
	return &info
}

func portalEndpoint(e model.RadiusEndpointInfo) model.RadiusEndpointInfo {
	e.AccessType, e.AccessEvidence = "portal", "Portal"
	return e
}

// An accounting Start can omit the authentication VSAs. Link only on an
// exact, short-lived session identity on this node, never username or time
// alone. No Class, CUI, reply attributes or device configuration are changed.
type loginKey struct{ sender, nas, username, id string }
type loginType struct {
	access, policy string
	until          time.Time
}
type recentLogins struct {
	mu        sync.Mutex
	items     map[loginKey]loginType
	nextSweep time.Time
}

func newRecentLogins() *recentLogins {
	return &recentLogins{items: make(map[loginKey]loginType)}
}

func (l *recentLogins) remember(r authRequest, e *model.RadiusEndpointInfo, now time.Time) {
	if l == nil || r.SenderIP == "" || r.NASIP == "" || r.Username == "" || len(r.Username) > 253 || len(r.SessionHex) > 506 {
		return
	}
	id, err := hex.DecodeString(r.SessionHex)
	if err != nil || len(id) == 0 {
		return
	}
	k := loginKey{r.SenderIP, r.NASIP, r.Username, string(id)}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e == nil || e.AccessType == "" || e.AccessType == "unknown" || e.AccessType == "test" {
		delete(l.items, k)
		return
	}
	if !now.Before(l.nextSweep) {
		l.nextSweep = now.Add(15 * time.Second)
		for key, value := range l.items {
			if !value.until.After(now) {
				delete(l.items, key)
			}
		}
	}
	if len(l.items) >= 8192 {
		delete(l.items, k)
		return
	}
	l.items[k] = loginType{access: e.AccessType, policy: e.AccessPolicy, until: now.Add(2 * time.Minute)}
}

func (l *recentLogins) account(r acctRequest, e *model.RadiusEndpointInfo, now time.Time) *model.RadiusEndpointInfo {
	if l == nil || r.SessionID == "" || r.SenderIP == "" {
		return e
	}
	k := loginKey{r.SenderIP, r.NASIP, r.Username, r.SessionID}
	l.mu.Lock()
	prev, ok := l.items[k]
	if ok && (normalizeStatus(r.Status) == "stop" || !prev.until.After(now)) {
		delete(l.items, k)
		ok = false
	}
	l.mu.Unlock()
	if !ok || normalizeStatus(r.Status) != "start" {
		return e
	}
	if e == nil {
		e = &model.RadiusEndpointInfo{}
	}
	if prev.policy != "" {
		// Carry the matched rule's exact label across to the session.
		e.ObservedAccessType, e.AccessPolicy = e.AccessType, prev.policy
		e.AccessType = prev.access
		e.AccessEvidence = "Acct-Session-Id"
		return e
	}
	if e.AccessType == "" || ((e.AccessType == "wireless" || e.AccessType == "wired") && (prev.access == "portal" || prev.access == "mab")) {
		e.AccessType, e.AccessEvidence = prev.access, "Acct-Session-Id"
	} else if e.AccessType != prev.access && (model.MatchAccessType(e.AccessType, "vpn") || model.MatchAccessType(prev.access, "vpn")) {
		e.AccessType, e.AccessEvidence = "unknown", "conflict"
	}
	return e
}

// Exact matches only. The NAS-Identifier and port ID are often shared across
// services, so mappings are opt-in, tied to a single sender and never used to
// override native evidence. Do not persist the raw attribute values in logs.
func mappedAccess(r authRequest, snap *snapshot.Snapshot) (string, string) {
	_, entry, ok := snap.DeviceByIP(r.SenderIP)
	if !ok || entry.RadiusSecret == "" || !entry.AllowsProtocol("radius") {
		return "", ""
	}
	id := r.NASIdentifier
	if r.NASIdentifierHex != "" {
		raw, err := hex.DecodeString(r.NASIdentifierHex)
		if err != nil {
			return "", ""
		}
		id = string(raw)
	}
	values := map[string]string{"NAS-Identifier": id}
	for key, encoded := range map[string]string{"Connect-Info": r.ConnectHex, "NAS-Port-Id": r.PortIDHex} {
		if raw, err := hex.DecodeString(encoded); err == nil {
			values[key] = string(raw)
		}
	}
	var kind, proof string
	for _, m := range snap.AccessMappings {
		if m.Device != entry.Name || m.IP != entry.IP || values[m.Attribute] != m.Value {
			continue
		}
		if kind != "" && kind != m.Type {
			return "unknown", "conflict"
		}
		kind, proof = m.Type, "mapping:"+m.Attribute
	}
	return kind, proof
}
