package model

import (
	"fmt"
	"strings"
)

// RadiusDictionary defines additional FreeRADIUS VSA names and wire types.
type RadiusDictionary []RadiusDictionaryVendor

type RadiusDictionaryVendor struct {
	Name       string                      `json:"name"`
	ID         uint32                      `json:"id"`
	Attributes []RadiusDictionaryAttribute `json:"attributes"`
}

type RadiusDictionaryAttribute struct {
	Name   string `json:"name"`
	Number uint8  `json:"number"`
	Type   string `json:"type"`
}

func (d RadiusDictionary) Validate() error {
	vendors, vendorIDs := map[string]bool{}, map[uint32]bool{}
	attributes := map[string]bool{}
	for _, vendor := range d {
		name := strings.ToLower(vendor.Name)
		if !radiusAttributeName.MatchString(vendor.Name) || vendor.ID == 0 || vendors[name] || vendorIDs[vendor.ID] {
			return fmt.Errorf("invalid or repeated RADIUS dictionary vendor %q", vendor.Name)
		}
		vendors[name], vendorIDs[vendor.ID] = true, true
		numbers := map[uint8]bool{}
		for _, attribute := range vendor.Attributes {
			name := strings.ToLower(attribute.Name)
			if !radiusAttributeName.MatchString(attribute.Name) || reservedRadiusAttribute(attribute.Name) ||
				attribute.Number == 0 || attributes[name] || numbers[attribute.Number] {
				return fmt.Errorf("invalid or repeated RADIUS dictionary attribute %q", attribute.Name)
			}
			switch attribute.Type {
			case "string", "integer", "octets", "ipaddr", "ipv6addr":
			default:
				return fmt.Errorf("unsupported RADIUS dictionary type %q", attribute.Type)
			}
			attributes[name], numbers[attribute.Number] = true, true
		}
	}
	return nil
}
