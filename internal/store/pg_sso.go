package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5/pgxpool"
	"halocta/internal/model"
)

var ErrSSOExists = errors.New("应用标识已存在")

type SSORegistration struct {
	model.SSOApplication
	SecretHash string `json:"-"`
}

// ReadSSORegistrations is also used by the issuer with a read-only database role.
func ReadSSORegistrations(ctx context.Context, pool *pgxpool.Pool, id string) ([]SSORegistration, error) {
	const from = " FROM public.sso_applications WHERE registration->'enabled'='true'::jsonb"
	query := "SELECT registration,''" + from + " ORDER BY id"
	var args []any
	if id != "" {
		query = "SELECT registration,secret_sha256" + from + " AND id=$1"
		args = []any{id}
	}
	rows, err := pool.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SSORegistration
	for rows.Next() {
		var v SSORegistration
		if err := rows.Scan(&v.SSOApplication, &v.SecretHash); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *PG) ActiveSSORegistrations(ctx context.Context, id string) ([]SSORegistration, error) {
	return ReadSSORegistrations(ctx, p.pool, id)
}

func (p *PG) SSOApplications(ctx context.Context) ([]model.SSOApplication, error) {
	rows, err := p.pool.Query(ctx, `SELECT registration FROM public.sso_applications ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.SSOApplication{}
	for rows.Next() {
		var a model.SSOApplication
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
func (p *PG) SaveSSOApplication(ctx context.Context, a model.SSOApplication, hash string) error {
	if hash != "" {
		tag, err := p.pool.Exec(ctx, `INSERT INTO public.sso_applications(id,registration,secret_sha256) VALUES ($1,$2,$3) ON CONFLICT (id) DO NOTHING`, a.ID, a, hash)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrSSOExists
		}
		return err
	}
	tag, err := p.pool.Exec(ctx, `UPDATE public.sso_applications SET registration=$2 WHERE id=$1 AND coalesce(registration->>'protocol','oidc')=coalesce(nullif($3,''),'oidc')`, a.ID, a, a.Protocol)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
func (p *PG) RotateSSOSecret(ctx context.Context, id, hash string) error {
	tag, err := p.pool.Exec(ctx, `UPDATE public.sso_applications SET secret_sha256=$2 WHERE id=$1 AND coalesce(registration->>'protocol','oidc')='oidc' `, id, hash)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func ReadSSOIssuer(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var issuer string
	err := pool.QueryRow(ctx, "SELECT COALESCE((SELECT issuer FROM public.sso_provider_settings WHERE singleton),'')").Scan(&issuer)
	return issuer, err
}
func (p *PG) SSOIssuer(ctx context.Context) (string, error) { return ReadSSOIssuer(ctx, p.pool) }
func (p *PG) SetSSOIssuer(ctx context.Context, issuer string) error {
	_, err := p.pool.Exec(ctx, "INSERT INTO public.sso_provider_settings (issuer) VALUES ($1) ON CONFLICT (singleton) DO UPDATE SET issuer=EXCLUDED.issuer", issuer)
	return err
}

func (p *PG) SAMLMetadataRegistration(ctx context.Context, id string) (string, error) {
	var raw string
	err := p.pool.QueryRow(ctx, "SELECT coalesce(registration->>'metadata_xml','') FROM public.sso_applications WHERE id=$1 AND registration->>'protocol'='saml'", id).Scan(&raw)
	return raw, err
}

const (
	ssoApplicationEventSQL = `(starts_with(action,'SAML · ') OR starts_with(action,'OIDC · ') OR starts_with(action,'单点登录 · '))`
	ssoMethodSQL           = `CASE WHEN starts_with(action,'SAML · ') THEN 'saml' ELSE 'oidc' END`
	ssoApplicationSQL      = `substr(action,strpos(action,' · ')+3)`
)

// The original OIDC issuer recorded the app display name after 单点登录 · .
// Portal sign-ins alone do not prove that an application received a response.
func (p *PG) lookupSSOLog(ctx context.Context, f AuthLogFilter) ([]model.AuthEvent, error) {
	if f.Node != "" || f.NASIP != "" || f.EndpointMAC != "" || (f.Site != "" && f.Site != SiteNone) {
		return nil, nil
	}
	rows, err := p.pool.Query(ctx, `SELECT at,username,source,result,
    `+ssoMethodSQL+` AS method, `+ssoApplicationSQL+` AS application
    FROM public.sso_runtime_audit
    WHERE `+ssoApplicationEventSQL+`
    AND ($1='' OR username=$1) AND ($2='' OR result=$2 OR ($2='failure' AND result<>'success'))
    AND ($3::timestamptz='0001-01-01 00:00:00Z' OR at >= $3) AND ($4::timestamptz='0001-01-01 00:00:00Z' OR at < $4)
    AND ($5='' OR strpos(lower(username||' '||action||' '||source),$5)>0)
    AND ($6='' OR username<>$6) AND ($7='' OR $7=`+ssoMethodSQL+`)
    ORDER BY at DESC,id DESC LIMIT $8`, f.Username, f.Result, f.From, f.To, f.Q, f.NotUser, f.Method, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var events []model.AuthEvent
	for rows.Next() {
		e := model.AuthEvent{Protocol: "sso"}
		if err := rows.Scan(&e.Time, &e.Username, &e.Source, &e.Result, &e.Method, &e.Application); err != nil {
			return nil, err
		}
		events = append(events, e)
	}
	return events, rows.Err()
}
