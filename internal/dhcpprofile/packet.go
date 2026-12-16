// Package dhcpprofile extracts bounded, client-supplied DHCPv4 observations.
// None of these fields establish identity or grant access.
package dhcpprofile

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"halocta/internal/model"
)

const maxPayload = 65507

type dhcpOptions struct {
	message               byte
	overload              byte
	prl, vendor, hostname []byte
}

func (o *dhcpOptions) read(data []byte, main bool) bool {
	for len(data) > 0 {
		code := data[0]
		data = data[1:]
		switch code {
		case 0:
			continue
		case 255:
			return true
		}
		if len(data) < 1 || int(data[0]) > len(data)-1 {
			return false
		}
		n := int(data[0])
		v := data[1 : 1+n]
		data = data[1+n:]
		var field *[]byte
		switch code {
		case 53:
			if !main || o.message != 0 || n != 1 || (v[0] != 1 && v[0] != 3 && v[0] != 8) {
				return false
			}
			o.message = v[0]
			continue
		case 52:
			if !main || o.overload != 0 || n != 1 || v[0] == 0 || v[0] > 3 {
				return false
			}
			o.overload = v[0]
			continue
		case 55:
			field = &o.prl
		case 60:
			field = &o.vendor
		case 12:
			field = &o.hostname
		default:
			continue
		}
		// The control plane accepts up to one complete 255-byte value.
		if n == 0 || len(*field)+n > 255 {
			return false
		}
		*field = append(*field, v...)
	}
	return false // the DHCP END option is mandatory
}

func printable(b []byte) string {
	if !utf8.Valid(b) || bytes.IndexFunc(b, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func packetAddress(b []byte) string {
	ip := netip.AddrFrom4([4]byte(b))
	if ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func usableIPv4(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Is4() && !addr.IsUnspecified() && !addr.IsMulticast() && addr.String() != "255.255.255.255"
}

func parseRequest(b []byte) (model.DHCPObservation, bool) {
	if len(b) < 244 || len(b) > maxPayload || b[0] != 1 || b[1] != 1 || b[2] != 6 ||
		binary.BigEndian.Uint32(b[236:240]) != 0x63825363 || b[28]&1 != 0 || [6]byte(b[28:34]) == [6]byte{} {
		return model.DHCPObservation{}, false
	}
	var o dhcpOptions
	if !o.read(b[240:], true) || o.message == 0 ||
		(o.overload&1 != 0 && !o.read(b[108:236], false)) ||
		(o.overload&2 != 0 && !o.read(b[44:108], false)) {
		return model.DHCPObservation{}, false
	}
	e := model.DHCPObservation{
		MAC:   net.HardwareAddr(b[28:34]).String(),
		Relay: packetAddress(b[24:28]), IP: packetAddress(b[12:16]),
		Hostname: printable(o.hostname), VendorClass: printable(o.vendor),
	}
	_, validRelay := model.DHCPIPv4(e.Relay)
	_, validClient := model.DHCPIPv4(e.IP)
	if (e.Relay != "" && !validRelay) || (e.IP != "" && !validClient) {
		return model.DHCPObservation{}, false
	}
	for _, opt := range o.prl {
		e.ParameterList = append(e.ParameterList, int(opt))
	}
	e.RefineFingerprint()
	return e, true
}
