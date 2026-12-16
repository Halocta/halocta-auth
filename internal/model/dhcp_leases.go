package model

import (
	"crypto/sha256"
	"encoding/binary"
	"net"
	"time"
)

// Control-plane heartbeats are limited to 1 MiB. Publish only complete snapshots.
const MaxDHCPLeaseBindings = 2048

func DHCPSubnetID(network string) uint32 {
	sum := sha256.Sum256([]byte(network))
	return binary.BigEndian.Uint32(sum[:4])
}

type DHCPLease struct {
	MAC      string    `json:"mac,omitempty"`
	Expires  time.Time `json:"expires"`
	Declined bool      `json:"declined,omitempty"`
}

type DHCPLeaseScope struct {
	Generation int64                `json:"generation"`
	Leases     map[string]DHCPLease `json:"leases"`            // IPv4 → current binding, including declined addresses
	Clients    map[string]string    `json:"clients,omitempty"` // management-derived index of unique bindings
}

type DHCPLeaseSnapshot struct {
	Sampled   time.Time                 `json:"sampled"`
	Truncated bool                      `json:"truncated,omitempty"`
	Scopes    map[string]DHCPLeaseScope `json:"scopes"`
}

// Index rejects malformed snapshots and reconstructs the MAC index rather than
// trusting index values from a registered node.
func (s *DHCPLeaseSnapshot) Index(now time.Time) bool {
	if s == nil || s.Sampled.Before(now.Add(-2*time.Minute)) || s.Sampled.After(now.Add(30*time.Second)) || len(s.Scopes) > 128 {
		return false
	}
	total := 0
	for id, scope := range s.Scopes {
		total += len(scope.Leases)
		if !dhcpSlug.MatchString(id) || scope.Generation <= 0 || total > MaxDHCPLeaseBindings || (s.Truncated && len(scope.Leases) != 0) {
			return false
		}
		scope.Clients = make(map[string]string, len(scope.Leases))
		for ip, l := range scope.Leases {
			if _, ok := DHCPIPv4(ip); !ok || !l.Expires.After(s.Sampled) {
				return false
			}
			if l.MAC == "" {
				continue
			}
			hw, err := net.ParseMAC(l.MAC)
			if err != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() != l.MAC || l.MAC == "00:00:00:00:00:00" {
				return false
			}
			if !l.Declined {
				if _, duplicate := scope.Clients[l.MAC]; duplicate {
					scope.Clients[l.MAC] = ""
				} else {
					scope.Clients[l.MAC] = ip
				}
			}
		}
		s.Scopes[id] = scope
	}
	return true
}
