package sidecar

import (
	"encoding/json"
	"strings"
	"time"

	"halocta/internal/model"
)

// Capture the network grant before EAP/MS-CHAP key material is attached.
// Unrecognized vendor attributes can carry credentials, so redact their values.
func (d Deps) logDecision(req authRequest, device model.Device, version int64, policyName, result, reason string, reply authResponse) {
	if d.AuthzLog == nil {
		return
	}
	detail, _ := json.Marshal(struct {
		Version    int64                     `json:"version"`
		Method     string                    `json:"method"`
		Attributes map[string][]string       `json:"attributes"`
		Endpoint   *model.RadiusEndpointInfo `json:"endpoint,omitempty"`
	}{version, req.Method, auditAttributes(reply), d.requestEndpoint})
	d.AuthzLog.Record(model.AuthzEvent{Time: time.Now(), Protocol: "radius", Kind: "network", Username: req.Username, Device: device.Name, NASIP: req.NASIP, Port: req.NASPort, Policy: policyName, Result: result, Reason: reason, Detail: string(detail)})
}

func auditAttributes(reply authResponse) map[string][]string {
	attrs := map[string][]string{}
	for name, raw := range reply {
		var values []string
		switch v := raw.(type) {
		case string:
			values = []string{v}
		case restReplyValues:
			values = v.Values
		default:
			continue
		}
		switch strings.ToLower(name) {
		case "filter-id", "session-timeout", "tunnel-private-group-id", "tunnel-type", "tunnel-medium-type", "service-type", "framed-ip-address", "framed-pool", "idle-timeout", "acct-interim-interval", "nas-filter-rule", "fortinet-group-name":
			attrs[name] = values
		case "cisco-avpair":
			for _, v := range values {
				key, _, _ := strings.Cut(v, "=")
				if strings.HasPrefix(key, "ip:inacl#") || strings.HasPrefix(key, "ip:outacl#") || key == "url-redirect-acl" {
					attrs[name] = append(attrs[name], v)
				} else {
					attrs[name] = append(attrs[name], "[redacted]")
				}
			}
		default:
			attrs[name] = []string{"[redacted]"}
		}
	}
	return attrs
}
