package model

// WirelessLeaseRequest is exchanged only by trusted RADIUS services. A Stop
// carries the opaque grant token echoed by the NAS, so a late Stop from a
// previous association cannot release the current association.
type WirelessLeaseRequest struct {
	Source  string `json:"source,omitempty"`
	Account string `json:"account,omitempty"`
	MAC     string `json:"mac"`
	Limit   int    `json:"limit,omitempty"`
	Seconds int    `json:"seconds,omitempty"`
	Token   string `json:"stop_token,omitempty"`
}

type WirelessLeaseResult struct {
	Allowed bool   `json:"allowed"`
	Token   string `json:"token,omitempty"`
}

const WirelessLeaseSeconds = 900
