package sidecar

import (
	"encoding/hex"
	"net"
	"strings"
	"unicode"
	"unicode/utf8"

	"halocta/internal/model"
	"halocta/internal/snapshot"
)

func radiusText(raw string) string {
	if len(raw) > 506 {
		return ""
	}
	b, err := hex.DecodeString(raw)
	if err != nil || !utf8.Valid(b) || strings.IndexFunc(string(b), unicode.IsControl) >= 0 {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func (a endpointAVPs) networkSSID() string {
	var fallback string
	if called, err := hex.DecodeString(a.CalledHex); err == nil {
		_, fallback = model.CalledRadio(string(called))
	}
	if a.SSIDHex == "" {
		return fallback
	}
	raw, err := hex.DecodeString(a.SSIDHex)
	name := string(raw)
	if err != nil || !model.ValidSSID(name) || (fallback != "" && fallback != name) {
		return ""
	}
	return name
}

func endpointInfo(r authRequest, s *snapshot.Snapshot) *model.RadiusEndpointInfo {
	vendor := senderVendor(r, s)
	if vendor == "aruba" || vendor == "aruba-instant" || vendor == "aruba-cx" {
		if r.ArubaSSIDHex != "" {
			r.SSIDHex = r.ArubaSSIDHex
		}
	} else {
		r.ArubaSSIDHex = ""
	}
	e := model.RadiusEndpointInfo{CalledStation: radiusText(r.CalledHex), SSID: r.networkSSID(), AP: radiusText(r.APHex), Type: radiusText(r.TypeHex)}
	bssid, suffix := model.CalledRadio(e.CalledStation)
	// RG-WS can send ap-name:SSID instead of the usual AP MAC prefix.
	if vendor == "ruijie" && bssid == "" && r.SSIDHex == "" && (r.PortType == "19" || strings.EqualFold(r.PortType, "Wireless-802.11")) {
		if name, network, ok := strings.Cut(e.CalledStation, ":"); ok && name != "" && !strings.Contains(network, ":") && model.ValidSSID(network) {
			e.AP, e.SSID = name, network
		}
	}
	if suffix != "" || e.SSID != "" || e.AP != "" || r.PortType == "Wireless-802.11" || r.PortType == "19" {
		e.BSSID = bssid
	}
	if e.AP != "" || e.BSSID != "" {
		controller, _, _ := s.DeviceByIP(r.ControllerIP)
		e.Controller = controller.Name
		ap := s.AccessPoints.Resolve(controller.Name, e.AP, e.BSSID)
		e.RegisteredAP, e.AccessSite = ap.Name, ap.Site
	}
	if len(r.PortType) <= 64 && strings.IndexFunc(r.PortType, unicode.IsControl) < 0 {
		e.PortType = r.PortType
	}
	if e.Type != "" {
		e.TypeSource = "nas"
	}
	mac := radiusText(r.StationHex)
	if mac == "" && r.Method == "pap" && snapshot.IsMAC(r.Username) {
		mac = r.Username
	}
	if snapshot.IsMAC(mac) {
		e.MAC = snapshot.NormalizeMAC(mac)
		if hw, err := net.ParseMAC(e.MAC); err == nil && hw[0]&2 != 0 {
			e.AddressKind = "local"
		}
		if ep, ok := s.Directory.LookupEndpoint(e.MAC); ok {
			e.Name = ep.Name
			if ep.DeviceType != "" {
				e.Type = ep.DeviceType
				e.TypeSource = "inventory"
			}
		}
	}
	e.AccessType, e.AccessEvidence = classifyAccess(vendor, r, e, r.Method == "")
	if e.AccessType == "" && len(s.AccessMappings) > 0 {
		e.AccessType, e.AccessEvidence = mappedAccess(r, s)
	}
	if e == (model.RadiusEndpointInfo{}) {
		return nil
	}
	return &e
}
