package store

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"halocta/internal/model"
)

func (p *PG) WirelessLease(ctx context.Context, r model.WirelessLeaseRequest) (model.WirelessLeaseResult, error) {
	var out model.WirelessLeaseResult
	mac, macErr := net.ParseMAC(r.MAC)
	if macErr != nil || len(mac) != 6 {
		return out, errors.New("invalid station address")
	}
	r.MAC = mac.String()
	if r.Token != "" {
		token, err := uuid.Parse(r.Token)
		if err != nil {
			return out, err
		}
		_, err = p.pool.Exec(ctx, "DELETE FROM wireless_device_leases WHERE mac=$1 AND token=$2", r.MAC, token.String())
		return model.WirelessLeaseResult{Allowed: err == nil}, err
	}
	if r.Limit < 1 || r.Limit > 1024 || r.Seconds < 1 || r.Seconds > model.WirelessLeaseSeconds || r.Account == "" || len(r.Account) > 512 || len(r.Source) > 256 {
		return out, errors.New("invalid wireless quota")
	}
	account := strings.ToLower(r.Account)
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// Count and reserve in a single serialized decision for this identity.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtext($1),hashtext($2))", r.Source, account); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM wireless_device_leases WHERE expires <= now()"); err != nil {
			return err
		}
		var count int
		var existing bool
		if err := tx.QueryRow(ctx, "SELECT count(*),coalesce(bool_or(mac=$3),false) FROM wireless_device_leases WHERE source=$1 AND account=$2", r.Source, account, r.MAC).Scan(&count, &existing); err != nil {
			return err
		}
		if !existing && count >= r.Limit {
			return nil
		}
		token, err := uuid.NewRandom()
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO wireless_device_leases(source,account,mac,token,expires)
			VALUES($1,$2,$3,$4,clock_timestamp()+make_interval(secs=>$5)+interval '10 seconds')
			ON CONFLICT(source,account,mac) DO UPDATE SET token=excluded.token,expires=greatest(wireless_device_leases.expires,excluded.expires)`, r.Source, account, r.MAC, token.String(), r.Seconds)
		out = model.WirelessLeaseResult{Allowed: true, Token: token.String()}
		return err
	})
	return out, err
}
