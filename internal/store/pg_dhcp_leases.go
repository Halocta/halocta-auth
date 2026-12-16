package store

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"halocta/internal/model"
)

type DHCPLeaseRow struct {
	IP      string    `json:"ip"`
	MAC     string    `json:"mac,omitempty"`
	Expires time.Time `json:"expires_at"`
}

type DHCPLeasePage struct {
	Network   string         `json:"network"`
	State     string         `json:"state"`
	Capacity  int64          `json:"capacity"`
	Allocated *int           `json:"allocated,omitempty"`
	Available *int64         `json:"available,omitempty"`
	Declined  *int           `json:"declined,omitempty"`
	Sampled   time.Time      `json:"sampled_at,omitzero"`
	Leases    []DHCPLeaseRow `json:"leases"`
}

type leaseSample struct {
	Sampled   time.Time                  `json:"sampled"`
	Truncated bool                       `json:"truncated"`
	Leases    map[string]model.DHCPLease `json:"leases"`
}

func (p *PG) SiteDHCPLeases(ctx context.Context, site, network string, limit, offset int) (DHCPLeasePage, error) {
	page := DHCPLeasePage{Network: network, State: "unavailable", Leases: []DHCPLeaseRow{}}
	var start, end string
	var samples []leaseSample
	var now time.Time
	err := p.pool.QueryRow(ctx, `SELECT net.settings->>'pool_start',net.settings->>'pool_end',
		((net.settings->>'pool_end')::inet-(net.settings->>'pool_start')::inet)+1,now(),
		COALESCE(jsonb_agg(jsonb_build_object('sampled',n.status#>'{dhcp_leases,sampled}',
		'truncated',COALESCE(n.status#>'{dhcp_leases,truncated}','false'::jsonb),'leases',scope.info->'leases'))
		FILTER(WHERE scope.info IS NOT NULL),'[]'::jsonb)
		FROM site_dhcp_networks net LEFT JOIN nodes n ON n.id IN (net.primary_node,net.standby_node) AND n.site=net.site
		  AND NOT n.disabled AND n.token_hash<>'' AND n.last_seen>=now()-interval '2 minutes'
		  AND n.status#>>'{service_status,dhcp,state}'='running' AND n.status#>>'{service_status,dhcp,reporting}'='true'
		  AND (n.status#>>'{dhcp_leases,sampled}')::timestamptz>=now()-interval '2 minutes'
		LEFT JOIN LATERAL (SELECT n.status #> ARRAY['dhcp_leases','scopes',net.id] AS info) scope
		  ON (scope.info->>'generation')::bigint=net.generation
		WHERE net.site=$1 AND net.id=$2 AND net.settings->>'mode'='server'
		GROUP BY net.site,net.id,net.settings`, site, network).Scan(&start, &end, &page.Capacity, &now, &samples)
	if errors.Is(err, pgx.ErrNoRows) {
		return page, ErrNotFound
	}
	if err != nil {
		return page, err
	}
	page.fill(samples, netip.MustParseAddr(start), netip.MustParseAddr(end), now, limit, offset)
	return page, nil
}

func (p *DHCPLeasePage) fill(samples []leaseSample, start, end netip.Addr, now time.Time, limit, offset int) {
	var bindings map[string]model.DHCPLease
	for _, sample := range samples {
		if p.Sampled.IsZero() || sample.Sampled.Before(p.Sampled) {
			p.Sampled = sample.Sampled
		}
		if sample.Truncated {
			p.State = "truncated"
			return
		}
		current := map[string]model.DHCPLease{}
		for ip, lease := range sample.Leases {
			addr, err := netip.ParseAddr(ip)
			if err == nil && addr.Compare(start) >= 0 && addr.Compare(end) <= 0 && lease.Expires.After(now) {
				current[ip] = lease
			}
		}
		if bindings == nil {
			bindings = current
			continue
		}
		if len(bindings) != len(current) {
			p.State = "conflict"
			return
		}
		for ip, lease := range current {
			peer, ok := bindings[ip]
			if !ok || peer.MAC != lease.MAC || peer.Declined != lease.Declined {
				p.State = "conflict"
				return
			}
			if lease.Expires.Before(peer.Expires) {
				bindings[ip] = lease
			}
		}
	}
	if bindings == nil {
		return
	}
	ips := make([]netip.Addr, 0, len(bindings))
	held := 0
	for ip, lease := range bindings {
		if lease.Declined {
			held++
			continue
		}
		ips = append(ips, netip.MustParseAddr(ip))
	}
	slices.SortFunc(ips, netip.Addr.Compare)
	used := len(ips)
	free := p.Capacity - int64(used+held)
	p.State, p.Allocated, p.Available, p.Declined = "ready", &used, &free, &held
	for _, addr := range ips[min(offset, used):min(offset+limit, used)] {
		ip := addr.String()
		lease := bindings[ip]
		p.Leases = append(p.Leases, DHCPLeaseRow{IP: ip, MAC: lease.MAC, Expires: lease.Expires})
	}
}
