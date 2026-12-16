package model

import (
	"encoding/hex"
	"fmt"
	"net"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AccessPoint is registered independently of the controller's inventory site.
type AccessPoint struct {
	Name         string   `json:"name"`
	Controller   string   `json:"controller"`
	Site         string   `json:"site"`
	ReportedName string   `json:"reported_name,omitempty"`
	BSSIDs       []string `json:"bssids,omitempty"`
}

func RadioMAC(s string) string {
	if len(s) == 12 {
		b, err := hex.DecodeString(s)
		if err == nil {
			return net.HardwareAddr(b).String()
		}
	}
	b, err := net.ParseMAC(s)
	if err != nil || len(b) != 6 {
		return ""
	}
	return b.String()
}

// CalledRadio reads a BSSID with an optional SSID suffix from Called-Station-Id.
func CalledRadio(called string) (string, string) {
	for _, width := range []int{17, 14, 12} {
		if len(called) < width || (len(called) > width && called[width] != ':') {
			continue
		}
		mac := RadioMAC(called[:width])
		if mac == "" {
			continue
		}
		if len(called) == width {
			return mac, ""
		}
		if ssid := called[width+1:]; ValidSSID(ssid) {
			return mac, ssid
		}
	}
	return "", ""
}

type radioKey struct{ controller, value string }
type APIndex struct{ names, radios map[radioKey]AccessPoint }

func NewAPIndex(aps []AccessPoint) (APIndex, error) {
	idx := APIndex{names: map[radioKey]AccessPoint{}, radios: map[radioKey]AccessPoint{}}
	seen := map[string]bool{}
	for _, a := range aps {
		for _, s := range []string{a.Name, a.Controller, a.Site, a.ReportedName} {
			if strings.TrimSpace(s) != s || len(s) > 253 || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
				return idx, fmt.Errorf("invalid AP text in %q", a.Name)
			}
		}
		if a.Name == "" || a.Controller == "" || a.Site == "" || (a.ReportedName == "" && len(a.BSSIDs) == 0) {
			return idx, fmt.Errorf("AP %q requires name, controller, site and a reported name or BSSID", a.Name)
		}
		if seen[a.Name] {
			return idx, fmt.Errorf("duplicate AP %q", a.Name)
		}
		seen[a.Name] = true
		if a.ReportedName != "" {
			key := radioKey{a.Controller, a.ReportedName}
			if _, exists := idx.names[key]; exists {
				return idx, fmt.Errorf("duplicate reported AP name %q on %q", a.ReportedName, a.Controller)
			}
			idx.names[key] = a
		}
		for _, s := range a.BSSIDs {
			mac := RadioMAC(s)
			if mac == "" {
				return idx, fmt.Errorf("invalid BSSID %q on AP %q", s, a.Name)
			}
			key := radioKey{a.Controller, mac}
			if _, exists := idx.radios[key]; exists {
				return idx, fmt.Errorf("duplicate BSSID %q on %q", mac, a.Controller)
			}
			idx.radios[key] = a
		}
	}
	return idx, nil
}

func (i APIndex) Resolve(controller, name, bssid string) AccessPoint {
	n := i.names[radioKey{controller, name}]
	b := i.radios[radioKey{controller, RadioMAC(bssid)}]
	if n.Name != "" && b.Name != "" && n.Name != b.Name {
		return AccessPoint{}
	}
	if b.Name != "" {
		return b
	}
	return n
}
