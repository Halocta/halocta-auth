package sidecar

import (
	"encoding/hex"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"halocta/internal/model"
)

type restReplyValues struct {
	Op     string   `json:"op"`
	Xlat   bool     `json:"do_xlat"`
	Values []string `json:"value"`
}

// FreeRADIUS parses JSON attributes through its quoted-string parser.
var radiusString = strings.NewReplacer("\\", "\\\\")

// The NAS accepts whole seconds. Never round a partial second past the
// account deadline, even if a long-lived identity outlasts a uint32 timer.
func accountSecondsRemaining(expires time.Time) int {
	left := time.Until(expires) / time.Second
	return int(max(0, min(left, math.MaxUint32, math.MaxInt)))
}

// Extract the most restrictive timeout from the generated reply. The
// caller emits a single canonical Session-Timeout, including when a vendor
// template used a different spelling or the REST value envelope.
func takeSessionTimeout(reply authResponse, limit int) (int, bool) {
	for name, value := range reply {
		if !strings.EqualFold(name, "Session-Timeout") {
			continue
		}
		var raw string
		switch v := value.(type) {
		case string:
			raw = v
		case restReplyValues:
			if len(v.Values) == 1 {
				raw = v.Values[0]
			}
		}
		n, err := strconv.ParseUint(raw, 10, 32)
		if err != nil {
			return 0, false
		}
		if int64(n) < int64(limit) {
			limit = int(n)
		}
		delete(reply, name)
	}
	return limit, true
}

func radiusReply(grant *model.RadiusAttrs, vendor string) (authResponse, error) {
	reply := authResponse{}
	if grant == nil {
		return reply, nil
	}
	if grant.AccountingGroup != "" {
		reply["Class"] = "0x" + hex.EncodeToString([]byte(grant.AccountingGroup))
	}
	if grant.VLAN != "" {
		reply["Tunnel-Private-Group-ID"] = grant.VLAN
		reply["Tunnel-Type"] = "VLAN"
		reply["Tunnel-Medium-Type"] = "IEEE-802"
	}
	for name, value := range map[string]string{
		"Session-Timeout": grant.SessionTimeout, "Filter-Id": grant.FilterID,
		"Service-Type": grant.ServiceType, "Framed-IP-Address": grant.FramedIP,
	} {
		if value != "" {
			reply[name] = value
		}
	}
	if grant.FramedPool != "" {
		reply["Framed-Pool"] = restReplyValues{Op: ":=", Values: []string{radiusString.Replace(grant.FramedPool)}}
	}
	if grant.IdleTimeout != 0 {
		reply["Idle-Timeout"] = strconv.FormatUint(uint64(grant.IdleTimeout), 10)
	}
	if grant.InterimInterval != 0 {
		reply["Acct-Interim-Interval"] = strconv.FormatUint(uint64(grant.InterimInterval), 10)
	}
	vendorAttrs := grant.VendorAttributes.ForVendor(vendor)
	for name, values := range vendorAttrs {
		if len(values) == 0 {
			continue
		}
		for standard := range reply {
			if strings.EqualFold(standard, name) {
				delete(reply, standard)
			}
		}
		reply[name] = restReplyValues{Op: ":=", Values: values}
	}
	if grant.ACL == nil {
		return reply, nil
	}

	// Measure decoded values before escaping. Eight bytes cover the header
	// and vendor wrapper for both standard attributes and ordinary VSAs.
	var wireBytes, count int
	for _, attr := range reply {
		switch value := attr.(type) {
		case string:
			wireBytes += len(value) + 8
			count++
		case restReplyValues:
			for _, item := range value.Values {
				wireBytes += len(item) + 8
				count++
			}
		}
	}
	var values []string
	if grant.ACL.Format == model.ACLNASFilterRule {
		// FreeRADIUS adds NUL between rules and splits the result across attributes.
		payloadBytes := -1
		for _, rule := range grant.ACL.Rules {
			rule = strings.TrimSpace(rule)
			values = append(values, radiusString.Replace(rule))
			payloadBytes += len(rule) + 1
		}
		segments := (payloadBytes + 252) / 253
		wireBytes += payloadBytes + 2*segments
		count += segments
		reply["NAS-Filter-Rule"] = restReplyValues{Op: ":=", Values: values}
	} else {
		if vendor = strings.ToLower(vendor); vendor != "cisco" && !strings.HasPrefix(vendor, "cisco-") {
			return nil, fmt.Errorf("inline Cisco ACL requires a Cisco NAS in the device inventory")
		}
		values = append(values, vendorAttrs["cisco-avpair"]...)
		for i, rule := range grant.ACL.Rules {
			value := fmt.Sprintf("%s%d=%s", grant.ACL.CiscoPrefix(), i+1, strings.TrimSpace(rule))
			wireBytes += len(value) + 8
			count++
			values = append(values, radiusString.Replace(value))
		}
		delete(reply, "cisco-avpair")
		reply["Cisco-AVPair"] = restReplyValues{Op: ":=", Values: values}
	}
	if wireBytes > model.MaxRadiusACLReplyBytes || count > 240 {
		return nil, fmt.Errorf("RADIUS reply with ACL exceeds the supported packet size")
	}
	return reply, nil
}
