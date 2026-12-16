package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"halocta/internal/model"
	"halocta/internal/store"
)

type ssoRuntime struct {
	pool        *pgxpool.Pool
	fingerprint string
	only        bool
	localFile   string // optional legacy portal-local identities during a migration
}

func openSSORuntime(ctx context.Context, file string) (*ssoRuntime, error) {
	raw, e := os.ReadFile(file)
	if e != nil {
		return nil, e
	}
	cfg, e := pgxpool.ParseConfig(strings.TrimSpace(string(raw)))
	if e != nil {
		return nil, errors.New("invalid SSO runtime database settings")
	}
	cfg.ConnConfig.ConnectTimeout = 4 * time.Second
	pool, e := pgxpool.NewWithConfig(ctx, cfg)
	if e != nil {
		return nil, e
	}
	return &ssoRuntime{pool: pool, only: os.Getenv("HALOCTA_SSO_ONLY") == "1", localFile: os.Getenv("SSO_LOCAL_DIRECTORY_FILE")}, nil
}
func (c *ssoRuntime) LoadConfig(ctx context.Context) (model.Config, int64, error) {
	var cfg model.Config
	e := c.pool.QueryRow(ctx, "SELECT config FROM public.sso_runtime_directory").Scan(&cfg)
	if e != nil {
		return cfg, 0, e
	}
	if c.localFile != "" {
		local, _, e := (store.JSONFile{Path: c.localFile}).LoadConfig(ctx)
		if e != nil {
			return cfg, 0, e
		}
		cfg.Users = local.Users
		factors := cfg.ManagedFactors[:0]
		for _, f := range cfg.ManagedFactors {
			if f.Source != "local" {
				factors = append(factors, f)
			}
		}
		cfg.ManagedFactors = factors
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
	}
	return cfg, 0, nil
}
func (c *ssoRuntime) ADFS(ctx context.Context, secret bool) (model.ADFSConnection, error) {
	var v model.ADFSConnection
	e := c.pool.QueryRow(ctx, "SELECT config,revision,client_secret<>'',CASE WHEN $1 THEN client_secret ELSE '' END FROM public.sso_runtime_federation", secret).Scan(&v, &v.Revision, &v.HasSecret, &v.Secret)
	if errors.Is(e, pgx.ErrNoRows) {
		e = nil
	}
	return v, e
}
func (c *ssoRuntime) SSOIssuer(ctx context.Context) (string, error) {
	var issuer string
	e := c.pool.QueryRow(ctx, "SELECT issuer FROM public.sso_runtime_provider").Scan(&issuer)
	if errors.Is(e, pgx.ErrNoRows) {
		e = nil
	}
	return issuer, e
}
func (c *ssoRuntime) ActiveSSORegistrations(ctx context.Context, id string) ([]store.SSORegistration, error) {
	rows, e := c.pool.Query(ctx, `SELECT registration,CASE WHEN $1='' THEN '' ELSE secret_sha256 END FROM public.sso_runtime_apps WHERE $1='' OR id=$1 ORDER BY id`, id)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var result []store.SSORegistration
	for rows.Next() {
		var v store.SSORegistration
		if e := rows.Scan(&v.SSOApplication, &v.SecretHash); e != nil {
			return nil, e
		}
		result = append(result, v)
	}
	return result, rows.Err()
}
func signingFingerprint(op *oidcProvider) string {
	pub, _ := x509.MarshalPKIXPublicKey(op.public.Key)
	h := sha256.New()
	h.Write(pub)
	h.Write(op.samlCert.Raw)
	return hex.EncodeToString(h.Sum(nil))
}
func (c *ssoRuntime) ready(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var ok bool
	e := c.pool.QueryRow(ctx, "SELECT public.sso_runtime_hello($1)", c.fingerprint).Scan(&ok)
	return e == nil && ok
}
func (c *ssoRuntime) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !c.ready(r.Context()) {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "SSO 节点未就绪", 503)
			return
		}
		if r.URL.Path == "/readyz" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
func ensureClusterKeys(dir string) error {
	for _, name := range []string{"sso-signing.key", "sso-saml.pem"} {
		if _, e := os.Stat(filepath.Join(dir, name)); e != nil {
			return errors.New("provision cluster SSO signing keys before starting a managed node")
		}
	}
	return nil
}

func (c *ssoRuntime) Locked(ctx context.Context, address string) bool {
	key := digest(address)
	var locked bool
	err := c.pool.QueryRow(ctx, "SELECT public.sso_attempt_locked($1)", key[:]).Scan(&locked)
	return err != nil || locked
}
func (c *ssoRuntime) RecordFailure(ctx context.Context, address string) {
	key := digest(address)
	_, _ = c.pool.Exec(ctx, "SELECT public.sso_attempt_failed($1)", key[:])
}

func (c *ssoRuntime) SAMLMetadataRegistration(ctx context.Context, id string) (string, error) {
	var raw string
	err := c.pool.QueryRow(ctx, "SELECT metadata_xml FROM public.sso_runtime_saml_metadata WHERE id=$1", id).Scan(&raw)
	return raw, err
}
