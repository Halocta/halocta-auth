package main

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"halocta/internal/model"
	"halocta/internal/store"
)

// adDirectory keeps preview-local identities separate from the live AD sources.
type adDirectory struct {
	local store.ConfigSource
	pool  *pgxpool.Pool
}

func openADDirectory(ctx context.Context, local store.ConfigSource, file string) (*adDirectory, error) {
	raw, e := os.ReadFile(file)
	if e != nil {
		return nil, e
	}
	dsn := strings.TrimSpace(string(raw))
	if dsn == "" {
		return nil, errors.New("empty AD directory connection file")
	}
	pool, e := pgxpool.New(ctx, dsn)
	if e != nil {
		return nil, errors.New("invalid AD directory connection settings")
	}
	return &adDirectory{local: local, pool: pool}, nil
}
func (d *adDirectory) LoadConfig(ctx context.Context) (model.Config, int64, error) {
	local, v, e := d.local.LoadConfig(ctx)
	if e != nil {
		return model.Config{}, 0, e
	}
	var cfg model.Config
	if e = d.pool.QueryRow(ctx, "SELECT config FROM public.employee_portal_ad_directory").Scan(&cfg); e != nil {
		return model.Config{}, 0, e
	}
	cfg.Users = local.Users
	for _, f := range local.ManagedFactors {
		if f.Source == "local" {
			cfg.ManagedFactors = append(cfg.ManagedFactors, f)
		}
	}
	for _, u := range local.DirectoryUsers {
		if u.Source == "local" {
			cfg.DirectoryUsers = append(cfg.DirectoryUsers, u)
		}
	}
	return cfg, v, nil
}

func (d *adDirectory) ActiveSSORegistrations(ctx context.Context, id string) ([]store.SSORegistration, error) {
	return store.ReadSSORegistrations(ctx, d.pool, id)
}

func (d *adDirectory) SSOIssuer(ctx context.Context) (string, error) {
	return store.ReadSSOIssuer(ctx, d.pool)
}

func (d *adDirectory) ADFS(ctx context.Context, secret bool) (model.ADFSConnection, error) {
	return store.ReadADFS(ctx, d.pool, secret)
}
