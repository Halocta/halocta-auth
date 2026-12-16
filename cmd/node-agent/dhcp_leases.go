package main

import (
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"time"

	"halocta/internal/model"
)

type keaLease struct {
	IP       string `json:"ip-address"`
	Hardware string `json:"hw-address"`
	Subnet   uint32 `json:"subnet-id"`
	State    int    `json:"state"`
	CLTT     int64  `json:"cltt"`
	Lifetime uint32 `json:"valid-lft"`
}

func keaLeasePage(socket, from string, deadline time.Time) ([]keaLease, bool) {
	d := net.Dialer{Deadline: deadline}
	c, err := d.Dial("unix", socket)
	if err != nil {
		return nil, false
	}
	defer c.Close()
	if err = c.SetDeadline(deadline); err != nil {
		return nil, false
	}
	req := map[string]any{"command": "lease4-get-page", "arguments": map[string]any{"from": from, "limit": 128}}
	if err = json.NewEncoder(c).Encode(req); err != nil {
		return nil, false
	}
	var reply struct {
		Result    *int `json:"result"`
		Arguments struct {
			Leases []keaLease `json:"leases"`
		} `json:"arguments"`
	}
	if json.NewDecoder(io.LimitReader(c, 2<<20)).Decode(&reply) != nil || reply.Result == nil {
		return nil, false
	}
	if *reply.Result == 3 {
		return nil, true
	}
	return reply.Arguments.Leases, *reply.Result == 0 && len(reply.Arguments.Leases) <= 128
}

// Query the running Kea process; memfile rotations, pending offers, releases and
// expired rows cannot be distinguished reliably by tailing a single CSV file.
func captureDHCPLeases(socket string, networks []model.DHCPNetwork, now time.Time) *model.DHCPLeaseSnapshot {
	subnets := make(map[uint32]model.DHCPNetwork)
	snapshot := &model.DHCPLeaseSnapshot{Sampled: now.UTC(), Scopes: map[string]model.DHCPLeaseScope{}}
	for _, n := range networks {
		if n.Mode == "server" {
			subnets[model.DHCPSubnetID(n.ID)] = n
			snapshot.Scopes[n.ID] = model.DHCPLeaseScope{Generation: n.Generation, Leases: map[string]model.DHCPLease{}}
		}
	}
	if len(subnets) == 0 {
		return nil
	}
	from := "start"
	deadline := time.Now().Add(2 * time.Second)
	active := 0
	for range 64 {
		page, ok := keaLeasePage(socket, from, deadline)
		if !ok {
			return nil
		}
		for _, l := range page {
			n, ok := subnets[l.Subnet]
			expire := time.Unix(l.CLTT+int64(l.Lifetime), 0).UTC()
			if !ok || (l.State != 0 && l.State != 1) || !expire.After(now) {
				continue
			}
			ip, ok := model.DHCPIPv4(l.IP)
			prefix, err := netip.ParsePrefix(n.CIDR)
			if !ok || err != nil || !prefix.Contains(ip) {
				continue
			}
			var mac string
			if hw, err := net.ParseMAC(l.Hardware); err == nil && len(hw) == 6 && hw[0]&1 == 0 && hw.String() != "00:00:00:00:00:00" {
				mac = hw.String()
			}
			snapshot.Scopes[n.ID].Leases[ip.String()] = model.DHCPLease{MAC: mac, Expires: expire, Declined: l.State == 1}
			active++
			if active > model.MaxDHCPLeaseBindings {
				return truncatedLeases(snapshot)
			}
		}
		if len(page) < 128 {
			return snapshot
		}
		next := page[len(page)-1].IP
		if _, ok := model.DHCPIPv4(next); !ok || next == from {
			return nil
		}
		from = next
	}
	return truncatedLeases(snapshot)
}

func truncatedLeases(snapshot *model.DHCPLeaseSnapshot) *model.DHCPLeaseSnapshot {
	snapshot.Truncated = true
	for id, scope := range snapshot.Scopes {
		scope.Leases = nil
		snapshot.Scopes[id] = scope
	}
	return snapshot
}
