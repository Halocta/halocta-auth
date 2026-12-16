package model

import "time"

// DHCPConfig is a site's desired DHCP configuration. Revision is used for compare-and-swap updates.
type DHCPConfig struct {
	Revision    int64            `json:"revision"`
	Networks    []DHCPNetwork    `json:"networks"`
	Retirements []DHCPRetirement `json:"retirements,omitempty"`
}

// DHCPRetirement records the old node's remaining responsibility for a subnet.
type DHCPRetirement struct {
	Network      string     `json:"network"`
	Node         string     `json:"node"`
	CIDR         string     `json:"cidr"`
	Revision     int64      `json:"revision"`
	ReleaseAfter *time.Time `json:"release_after,omitempty"`
}

// DHCPHAHealth is the local and peer state reported by the node's DHCP daemon.
type DHCPHAHealth struct {
	Role          string `json:"role"`
	State         string `json:"state"`
	PeerState     string `json:"peer_state"`
	PeerReachable bool   `json:"peer_reachable"`
}

type DHCPNetwork struct {
	ID               string       `json:"id"`
	Name             string       `json:"name"`
	Mode             string       `json:"mode"`
	PausedMode       string       `json:"paused_mode,omitempty"`
	Interface        string       `json:"interface"`
	StandbyInterface string       `json:"standby_interface,omitempty"`
	VLAN             int          `json:"vlan"`
	CIDR             string       `json:"cidr"`
	PrimaryNode      string       `json:"primary_node"`
	StandbyNode      string       `json:"standby_node"`
	PrimaryIP        string       `json:"primary_ip"`
	StandbyIP        string       `json:"standby_ip"`
	PoolStart        string       `json:"pool_start"`
	PoolEnd          string       `json:"pool_end"`
	Gateway          string       `json:"gateway"`
	DNS              []string     `json:"dns"`
	Options          []DHCPOption `json:"options,omitempty"`
	LeaseSeconds     int          `json:"lease_seconds"`
	RelayIPs         []string     `json:"relay_ips"`
	NASIPs           []string     `json:"nas_ips"`
	Generation       int64        `json:"generation"`
	HAKey            string       `json:"ha_key,omitempty"`
}

// InterfaceForNode resolves the shared interface name used by earlier configurations
// as well as explicit bindings on sites with different hardware on each member.
func (n DHCPNetwork) InterfaceForNode(node string) string {
	if node == "" {
		return ""
	}
	if node == n.StandbyNode && n.StandbyInterface != "" {
		return n.StandbyInterface
	}
	if node == n.PrimaryNode || node == n.StandbyNode {
		return n.Interface
	}
	return ""
}

// DHCPObservation describes one client on one network generation. Node and FirstSeen
// are assigned by the receiving control plane and are only meaningful on read.
type DHCPObservation struct {
	Network          string    `json:"network"`
	Generation       int64     `json:"generation"`
	Source           string    `json:"source"`
	MAC              string    `json:"mac"`
	VLAN             int       `json:"vlan"`
	Relay            string    `json:"relay,omitempty"`
	IP               string    `json:"ip,omitempty"`
	AssignedIP       string    `json:"assigned_ip,omitempty"`
	LeaseExpiresAt   time.Time `json:"lease_expires_at,omitzero"`
	LastAccountingIP string    `json:"last_accounting_ip,omitempty"`
	LastAccountingAt time.Time `json:"last_accounting_at,omitzero"`
	ObservedAt       time.Time `json:"observed_at"`
	Hostname         string    `json:"hostname,omitempty"`
	VendorClass      string    `json:"vendor_class,omitempty"`
	ParameterList    []int     `json:"parameter_list,omitempty"`
	Platform         string    `json:"platform,omitempty"`
	OSFamily         string    `json:"os_family,omitempty"`
	DeviceType       string    `json:"device_type,omitempty"`
	Confidence       string    `json:"confidence"`
	Evidence         string    `json:"evidence,omitempty"`
	Node             string    `json:"node,omitempty"`
	FirstSeen        time.Time `json:"first_seen,omitzero"`
	FingerprintAt    time.Time `json:"fingerprint_at,omitzero"`
}
