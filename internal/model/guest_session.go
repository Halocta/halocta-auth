package model

import (
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// GuestSession is an observation of an applied Portal registration. It cannot
// authorize a reconnect. Keep it separate from credentials and device grants.
type GuestSession struct {
	Portal        string     `json:"portal"`
	MAC           string     `json:"mac"`
	NAS           string     `json:"nas"`
	Device        string     `json:"device"`
	IP            string     `json:"ip,omitempty"`
	SSID          string     `json:"ssid,omitempty"`
	Method        string     `json:"method"`
	Visitor       string     `json:"visitor,omitempty"`
	Company       string     `json:"company,omitempty"`
	Approver      string     `json:"approver,omitempty"`
	Policy        string     `json:"policy"`
	EndpointGroup string     `json:"endpoint_group,omitempty"`
	Source        string     `json:"source"`
	StartedAt     time.Time  `json:"started_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RememberUntil *time.Time `json:"remember_until,omitempty"`
	Resumed       bool       `json:"resumed"`
}

type GuestSessionReport struct {
	Version   int64          `json:"version"`
	Sessions  []GuestSession `json:"sessions"`
	Truncated bool           `json:"truncated,omitempty"`
}

// Valid bounds node telemetry independently of the access decision.
func (row GuestSession) Valid(now time.Time) bool {
	mac, err := net.ParseMAC(row.MAC)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() != row.MAC || row.MAC == "00:00:00:00:00:00" {
		return false
	}
	if row.NAS == "" || !ValidPortalSlug(row.Portal) || row.Policy == "" || row.Device == "" ||
		(row.Source != "cwa" && row.Source != "gateway") ||
		(row.Method != "self-register" && row.Method != "sponsor") ||
		(row.Method == "sponsor") != (row.Approver != "") ||
		row.StartedAt.IsZero() || row.StartedAt.After(now.Add(time.Minute)) || !row.ExpiresAt.After(row.StartedAt) ||
		(row.SSID != "" && !ValidSSID(row.SSID)) {
		return false
	}
	for _, value := range []string{row.Visitor, row.Company, row.Device, row.Approver, row.Policy, row.EndpointGroup} {
		if len(value) > 1024 || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return false
		}
	}
	if utf8.RuneCountInString(row.Visitor) > 64 || utf8.RuneCountInString(row.Company) > 100 {
		return false
	}
	for _, address := range []string{row.NAS, row.IP} {
		if address == "" {
			continue
		}
		a, err := netip.ParseAddr(address)
		if err != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return false
		}
	}
	return true
}
