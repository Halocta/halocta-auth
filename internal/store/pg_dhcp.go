package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	"halocta/internal/model"
)

var (
	ErrDHCPRevision    = errors.New("DHCP 配置已被其他管理员修改，请刷新后重试")
	ErrDHCPNode        = errors.New("所选节点必须已在本站点登记、完成注册且启用")
	ErrDHCPOptionsNode = errors.New("节点尚未上报 DHCP 自定义选项支持，请升级节点并等待心跳")
	ErrDHCPHandoff     = errors.New("DHCP 地址服务尚未完成交接")
	ErrDHCPAssigned    = errors.New("节点仍承担 DHCP 服务，请先取消其网络分配")
)

const siteDHCPQuery = `SELECT s.dhcp_revision, COALESCE(
	(SELECT jsonb_agg(d.settings ORDER BY d.id) FROM site_dhcp_networks d WHERE d.site=s.name),'[]'::jsonb)
	FROM sites s WHERE s.name=$1`

func scanDHCPConfig(row pgx.Row) (model.DHCPConfig, error) {
	var c model.DHCPConfig
	err := row.Scan(&c.Revision, &c.Networks)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return c, err
}

func (p *PG) SiteDHCP(ctx context.Context, site string) (model.DHCPConfig, error) {
	var cfg model.DHCPConfig
	err := p.pool.QueryRow(ctx, `SELECT c.*, COALESCE((SELECT jsonb_agg(jsonb_build_object(
		'network',network,'node',node,'cidr',subnet::text,'revision',revision,'release_after',acknowledged_at+lease_seconds*interval '1 second')
		ORDER BY network,node) FROM site_dhcp_retirements WHERE site=$1 AND
		(acknowledged_at IS NULL OR acknowledged_at+lease_seconds*interval '1 second'>now())),'[]'::jsonb)
		FROM (`+siteDHCPQuery+`) c`, site).Scan(&cfg.Revision, &cfg.Networks, &cfg.Retirements)
	if errors.Is(err, pgx.ErrNoRows) {
		err = ErrNotFound
	}
	return cfg, err
}

func (p *PG) NodeDHCP(ctx context.Context, id, tokenHash string) (model.DHCPConfig, error) {
	cfg, err := scanDHCPConfig(p.pool.QueryRow(ctx, `
		SELECT s.dhcp_revision, COALESCE((SELECT jsonb_agg(d.settings ||
			CASE WHEN k.secret IS NOT NULL THEN jsonb_build_object('ha_key',halocta_read_text('dhcp-ha:'||k.key_id,k.secret))
			     ELSE '{}'::jsonb END ORDER BY d.id)
			FROM site_dhcp_networks d LEFT JOIN site_dhcp_ha_keys k ON
				d.settings->>'mode'='server' AND k.site=d.site AND k.primary_node=d.primary_node AND k.standby_node=d.standby_node
			WHERE d.site=n.site AND (d.primary_node=n.id OR d.standby_node=n.id)), '[]'::jsonb)
		FROM nodes n JOIN sites s ON s.name=n.site WHERE n.id=$1 AND n.token_hash=$2 AND n.token_hash<>'' AND NOT n.disabled`, id, tokenHash))
	if err != nil {
		return model.DHCPConfig{}, err
	}
	for i := range cfg.Networks {
		network := &cfg.Networks[i]
		network.Interface = network.InterfaceForNode(id)
		network.StandbyInterface = ""
	}
	return cfg, nil
}

func (p *PG) SaveSiteDHCP(ctx context.Context, site string, next model.DHCPConfig) (model.DHCPConfig, error) {
	if err := next.Validate(); err != nil {
		return model.DHCPConfig{}, err
	}
	slices.SortFunc(next.Networks, func(a, b model.DHCPNetwork) int { return strings.Compare(a.ID, b.ID) })
	for i := range next.Networks {
		if next.Networks[i].StandbyInterface == next.Networks[i].Interface {
			next.Networks[i].StandbyInterface = ""
		}
		options := next.Networks[i].Options
		// Legacy scopes omit this JSON field. Re-saving an empty array or a
		// reordered list must not change the revision or remove observations.
		if len(options) == 0 {
			next.Networks[i].Options = nil
		} else {
			slices.SortFunc(options, func(a, b model.DHCPOption) int { return a.Code - b.Code })
		}
	}
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var revision int64
		err := tx.QueryRow(ctx, `SELECT dhcp_revision FROM sites WHERE name=$1 FOR UPDATE`, site).Scan(&revision)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if next.Revision != revision {
			return ErrDHCPRevision
		}
		old, err := scanDHCPConfig(tx.QueryRow(ctx, siteDHCPQuery, site))
		if err != nil {
			return err
		}
		existing := make(map[string]model.DHCPNetwork, len(old.Networks))
		for _, n := range old.Networks {
			existing[n.ID] = n
		}
		ids := make([]string, 0, len(next.Networks))
		needsOptions := make(map[string]bool)
		for _, n := range next.Networks {
			ids = append(ids, n.ID)
			if n.Mode == "disabled" {
				continue
			}
			prev := existing[n.ID]
			for _, id := range []string{n.PrimaryNode, n.StandbyNode} {
				if id == "" {
					continue
				}
				assignedBefore := prev.Mode == "server" && (id == prev.PrimaryNode || id == prev.StandbyNode)
				changedOptions := len(n.Options) != 0 && (!assignedBefore || !slices.Equal(prev.Options, n.Options))
				needsOptions[id] = needsOptions[id] || changedOptions
			}
		}
		// Lock enrolled members until both their eligibility and their assignment are committed.
		for id, required := range needsOptions {
			var eligible, supportsOptions bool
			err = tx.QueryRow(ctx, `SELECT NOT disabled AND token_hash<>'',
				COALESCE(status #> '{service_status,dhcp,subnet_options}' = 'true'::jsonb,false)
				FROM nodes WHERE id=$1 AND site=$2 FOR SHARE`, id, site).Scan(&eligible, &supportsOptions)
			if errors.Is(err, pgx.ErrNoRows) || (err == nil && !eligible) {
				return fmt.Errorf("%s: %w", id, ErrDHCPNode)
			}
			if err != nil {
				return err
			}
			if required && !supportsOptions {
				return fmt.Errorf("%s: %w", id, ErrDHCPOptionsNode)
			}
		}
		if err = protectDHCPHandoff(ctx, tx, site, revision+1, old.Networks, next.Networks); err != nil {
			return err
		}
		removed, err := tx.Exec(ctx, `DELETE FROM site_dhcp_networks WHERE site=$1 AND NOT(id=ANY($2::text[]))`, site, ids)
		if err != nil {
			return err
		}
		changed := removed.RowsAffected() > 0
		for i, n := range next.Networks {
			prev, had := existing[n.ID]
			n.Generation = prev.Generation
			if had && reflect.DeepEqual(n, prev) {
				next.Networks[i] = n
				continue
			}
			changed = true
			// Display-name edits retain their accumulated observations.
			prev.Name = n.Name
			if !had || !reflect.DeepEqual(n, prev) {
				n.Generation = revision + 1
				if had {
					if _, err = tx.Exec(ctx, `DELETE FROM site_dhcp_observations WHERE site=$1 AND network=$2`, site, n.ID); err != nil {
						return err
					}
				}
			}
			primary, standby := n.PrimaryNode, n.StandbyNode
			if n.Mode == "disabled" {
				primary, standby = "", ""
			}
			_, err = tx.Exec(ctx, `INSERT INTO site_dhcp_networks(site,id,generation,settings,primary_node,standby_node,max_lease_seconds)
				VALUES($1,$2,$3,$4,nullif($5,''),nullif($6,''),$7)
				ON CONFLICT(site,id) DO UPDATE SET generation=EXCLUDED.generation, settings=EXCLUDED.settings,
				primary_node=EXCLUDED.primary_node,standby_node=EXCLUDED.standby_node, max_lease_seconds=CASE WHEN EXCLUDED.settings->>'mode'='server' THEN GREATEST(site_dhcp_networks.max_lease_seconds,EXCLUDED.max_lease_seconds) ELSE 0 END`, site, n.ID, n.Generation, n, primary, standby, n.LeaseSeconds)
			if err != nil {
				return err
			}
			if n.Mode == "server" && standby != "" {
				var seed [32]byte
				if _, err = rand.Read(seed[:]); err != nil {
					return err
				}
				_, err = tx.Exec(ctx, `INSERT INTO site_dhcp_ha_keys(site,primary_node,standby_node,key_id,secret)
					SELECT $1,$2,$3,k,halocta_write_text('dhcp-ha:'||k,$4) FROM (SELECT gen_random_uuid() AS k) t
					ON CONFLICT DO NOTHING`, site, primary, standby, base64.RawURLEncoding.EncodeToString(seed[:]))
				if err != nil {
					return err
				}
			}
			next.Networks[i] = n
		}
		if !changed {
			return nil
		}
		if _, err = tx.Exec(ctx, `DELETE FROM site_dhcp_ha_keys k WHERE k.site=$1 AND NOT EXISTS(
			SELECT FROM site_dhcp_networks d WHERE d.site=k.site AND d.settings->>'mode'='server'
			AND d.primary_node=k.primary_node AND d.standby_node=k.standby_node)`, site); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `UPDATE sites SET dhcp_revision=dhcp_revision+1 WHERE name=$1 RETURNING dhcp_revision`, site).Scan(&next.Revision)
	})
	return next, err
}
