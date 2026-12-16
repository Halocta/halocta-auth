package model

import (
	"slices"
	"strings"
)

const legacyAppleEvidence = "DHCP options 12 and 55: Apple product hostname and matching parameter order"
const appleEvidence = "DHCP option 55: parameter order observed on Apple clients"

// RefineFingerprint uses DHCP options independently of the client-supplied hostname.
// An Apple-like request list identifies a possible platform, not a particular product.
func (e *DHCPObservation) RefineFingerprint() {
	vendor := strings.ToLower(e.VendorClass)
	if e.Confidence == "inferred" {
		switch {
		case e.Evidence == legacyAppleEvidence:
			// Older probes inferred hardware and OS from the user-editable name.
			// The recorded evidence also attests to a matching option 55 sample.
			e.Platform, e.OSFamily, e.DeviceType, e.Evidence = "Apple", "", "", appleEvidence
		case e.OSFamily == "Android":
			e.Platform = "Android"
		}
		return
	}
	if e.Confidence != "" && e.Confidence != "unknown" || e.OSFamily != "" || e.DeviceType != "" {
		return
	}
	e.Confidence = "unknown"
	switch {
	case strings.HasPrefix(vendor, "android-dhcp-") && len(vendor) > len("android-dhcp-"):
		e.Platform, e.OSFamily, e.Evidence = "Android", "Android", "DHCP option 60: Android DHCP client"
	case vendor == "msft 5.0":
		e.OSFamily, e.Evidence = "Windows", "DHCP option 60: Microsoft DHCP client"
	case vendor == "" && slices.Equal(e.ParameterList, []int{1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252}):
		e.OSFamily, e.Evidence = "Windows", "DHCP option 55: Windows reference parameter order"
	case vendor == "" && appleParameterOrder(e.ParameterList):
		e.Platform, e.Evidence = "Apple", appleEvidence
	default:
		return
	}
	e.Confidence = "inferred"
	if e.FingerprintAt.IsZero() {
		e.FingerprintAt = e.ObservedAt
	}
}

func appleParameterOrder(list []int) bool {
	return slices.Equal(list, []int{1, 121, 3, 6, 15, 119, 252}) ||
		slices.Equal(list, []int{1, 121, 3, 6, 15, 114, 119, 252}) ||
		slices.Equal(list, []int{1, 121, 3, 6, 15, 108, 114, 119, 252}) ||
		slices.Equal(list, []int{1, 121, 3, 6, 15, 108, 114, 119, 162, 252})
}
