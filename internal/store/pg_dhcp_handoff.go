package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"halocta/internal/model"
)

// A detached server can continue leasing from its last applied configuration.
// A stopped server's leases also outlive the daemon. Remember both boundaries
// independently of the editable network row and any subsequent site revisions.
func protectDHCPHandoff(ctx context.Context, tx pgx.Tx, site string, revision int64, old, next []model.DHCPNetwork) error {
	servers := make(map[string]model.DHCPNetwork)
	for _, n := range next {
		if n.Mode == "server" {
			servers[n.ID] = n
		}
	}
	for _, prev := range old {
		if prev.Mode != "server" {
			continue
		}
		n, active := servers[prev.ID]
		if active {
			if n.PrimaryNode != prev.PrimaryNode || n.StandbyNode != prev.StandbyNode || n.PrimaryIP != prev.PrimaryIP || n.StandbyIP != prev.StandbyIP ||
				n.CIDR != prev.CIDR || n.Interface != prev.Interface || n.StandbyInterface != prev.StandbyInterface ||
				n.VLAN != prev.VLAN || n.PoolStart != prev.PoolStart || n.PoolEnd != prev.PoolEnd {
				return fmt.Errorf("%w：请先停用 %s，再迁移节点、地址池或接口", ErrDHCPHandoff, prev.Name)
			}
			continue
		}
		_, err := tx.Exec(ctx, `INSERT INTO site_dhcp_retirements(site,network,revision,node,subnet,lease_seconds)
			SELECT d.site,d.id,$3,member,$4::cidr,greatest(d.max_lease_seconds,$5)
			FROM site_dhcp_networks d CROSS JOIN LATERAL unnest(ARRAY[d.primary_node,d.standby_node]) member
			WHERE d.site=$1 AND d.id=$2 AND member IS NOT NULL`, site, prev.ID, revision, prev.CIDR, prev.LeaseSeconds)
		if err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM site_dhcp_retirements WHERE site=$1 AND acknowledged_at+lease_seconds*interval '1 second'<=now()`, site); err != nil {
		return err
	}
	for _, n := range servers {
		var node string
		var until *time.Time
		err := tx.QueryRow(ctx, `SELECT node,acknowledged_at+lease_seconds*interval '1 second' FROM site_dhcp_retirements WHERE site=$1 AND subnet && $2::cidr
			ORDER BY acknowledged_at+lease_seconds*interval '1 second' DESC NULLS FIRST,node LIMIT 1`, site, n.CIDR).Scan(&node, &until)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if until == nil {
			return fmt.Errorf("%w：等待 %s 确认已撤销旧网段 %s 的地址服务", ErrDHCPHandoff, node, n.CIDR)
		}
		return fmt.Errorf("%w：旧租约最迟于 %s 到期，此后可启用 %s", ErrDHCPHandoff, until.UTC().Format(time.RFC3339), n.Name)
	}
	return nil
}

func canDeleteDHCPSite(ctx context.Context, tx pgx.Tx, site string) error {
	var name string
	err := tx.QueryRow(ctx, `SELECT name FROM sites WHERE name=$1 FOR UPDATE`, site).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM site_dhcp_retirements WHERE site=$1 AND acknowledged_at+lease_seconds*interval '1 second'<=now()`, site); err != nil {
		return err
	}
	var inUse bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM site_dhcp_networks WHERE site=$1 AND settings->>'mode'='server')
		OR EXISTS(SELECT FROM site_dhcp_retirements WHERE site=$1)`, site).Scan(&inUse)
	if err == nil && inUse {
		return fmt.Errorf("%w：请先停用本站地址服务，等待节点确认和租约到期", ErrDHCPHandoff)
	}
	return err
}
