package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"halocta/internal/model"
)

var ErrPortalGateway = errors.New("访客网关需要有效的 IPv4 设备，请先在访客接入中调整选择")
var ErrRestoreWouldClear = errors.New("此设备备份将清空现有用户或策略，已停止恢复")

// The caller holds configWriteLock through both the inventory change and
// the check. The selected name is the root, including its additional IPs.
func validateGatewayReferences(ctx context.Context, tx pgx.Tx, portal model.PortalSettings) error {
	for _, profile := range portal.Portals {
		if len(profile.PortalDevices) == 0 {
			continue
		}
		var missing string
		err := tx.QueryRow(ctx, `SELECT selected FROM unnest($1::text[]) selected
 WHERE NOT EXISTS (SELECT FROM devices WHERE name=selected AND parent_device IS NULL) LIMIT 1`, profile.PortalDevices).Scan(&missing)
		if err == nil {
			return fmt.Errorf("%w · %s · %s", ErrPortalGateway, profile.PortalName, missing)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	if !portal.GatewayEnabled || len(portal.GatewayDevices) == 0 {
		return nil
	}
	var missing string
	err := tx.QueryRow(ctx, `SELECT selected FROM unnest($1::text[]) selected
 WHERE NOT EXISTS (SELECT FROM devices d
 JOIN devices addr ON addr.name=d.name OR addr.parent_device=d.name
 WHERE d.name=selected AND d.parent_device IS NULL
 AND split_part(addr.ip,'/',1) ~ `+radiusIPv4Pattern+`) LIMIT 1`, portal.GatewayDevices).Scan(&missing)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("%w · %s", ErrPortalGateway, missing)
}

func checkSavedGateways(ctx context.Context, tx pgx.Tx) error {
	var p model.PortalSettings
	err := tx.QueryRow(ctx, "SELECT value FROM settings WHERE section='portal' AND (value ? 'gateway_devices' OR value ? 'portals')").Scan(&p)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return validateGatewayReferences(ctx, tx, p)
}
