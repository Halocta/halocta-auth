package store

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

type HTTPSAssetMetadata struct {
	ID, Source  string
	IssuerChain string
	HasKey      bool
	Services    []string
}

// Inventory lookups include historical versions. Only listeners selecting the
// exact leaf are reported under its fingerprint.
func (p *PG) HTTPSCertificateAssets(ctx context.Context) (map[string]HTTPSAssetMetadata, error) {
	rows, err := p.pool.Query(ctx, `SELECT v.fingerprint,a.id,a.source,v.protected_key LIKE 'ENC1:%',v.chain_pem,
        ARRAY(SELECT name FROM https_services s WHERE (s.certificate_id,s.certificate_version)=(v.asset_id,v.version) ORDER BY name)
        FROM https_certificate_assets a JOIN https_certificate_versions v ON v.asset_id=a.id
        ORDER BY a.source,a.id,v.version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]HTTPSAssetMetadata)
	for rows.Next() {
		var fp string
		var info HTTPSAssetMetadata
		if err := rows.Scan(&fp, &info.ID, &info.Source, &info.HasKey, &info.IssuerChain, &info.Services); err != nil {
			return nil, err
		}
		key := info.Source + ":" + fp
		if old, found := out[key]; found {
			services := append(old.Services, info.Services...)
			slices.Sort(services)
			if old.HasKey || !info.HasKey {
				info = old
			}
			info.Services = slices.Compact(services)
		}
		out[key] = info
	}
	return out, rows.Err()
}

// Register inventory and optional platform custody atomically. A repeated
// public registration can never change or release an already hosted key.
func (p *PG) RecordExternalHTTPSCertificate(ctx context.Context, c CertRecord, cert HTTPSIssuedCertificate, protectedKey, actor string) (managed bool, err error) {
	if cert.Fingerprint == "" || c.CertPEM == "" || cert.Leaf != c.CertPEM || (protectedKey != "" && !strings.HasPrefix(protectedKey, "ENC1:")) {
		return false, ErrEnrollmentConflict
	}
	id := "ext-" + strings.ToUpper(cert.Fingerprint)
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", id); err != nil {
			return err
		}
		// A SAN certificate can be registered under more than one hostname. Keep
		// one certificate record for that leaf regardless of the selected host.
		var name string
		err := tx.QueryRow(ctx, "SELECT inventory_name FROM https_certificate_assets WHERE id=$1", id).Scan(&name)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if name == "" {
			// Releases predating assets indexed the same public certificate by
			// the hostname supplied during registration.
			err = tx.QueryRow(ctx, `SELECT name FROM certificates WHERE type='https' AND cert_pem=$1
                AND coalesce(key_pem,'')='' ORDER BY created_at,name LIMIT 1`, c.CertPEM).Scan(&name)
			if errors.Is(err, pgx.ErrNoRows) {
				name = c.Name
			} else if err != nil {
				return err
			}
		}
		if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "certificate-inventory:"+name); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO certificates(name,type,subject,issuer,not_after,cert_pem)
            VALUES($1,'https',$2,$3,$4,$5) ON CONFLICT(name) DO UPDATE SET not_after=EXCLUDED.not_after
            WHERE certificates.type='https' AND certificates.cert_pem=EXCLUDED.cert_pem AND coalesce(certificates.key_pem,'')=''`,
			name, c.Subject, c.Issuer, c.NotAfter, c.CertPEM)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrEnrollmentConflict
		}
		if _, err = tx.Exec(ctx, `INSERT INTO https_certificate_assets(id,source,inventory_name)
            VALUES($1,'external',$2) ON CONFLICT(id) DO NOTHING`, id, name); err != nil {
			return err
		}
		// Once hosted, the chain and trust anchor belong to the currently selected
		// material. A later inventory operation must never mutate a live binding.
		err = tx.QueryRow(ctx, `INSERT INTO https_certificate_versions AS v(asset_id,version,leaf_pem,chain_pem,root_pem,fingerprint,display_name,protected_key)
            VALUES($1,1,$2,$3,$4,$5,$6,$7) ON CONFLICT(asset_id,version) DO UPDATE SET
            protected_key=CASE WHEN v.protected_key='' THEN EXCLUDED.protected_key ELSE v.protected_key END,
            chain_pem=CASE WHEN v.protected_key='' THEN EXCLUDED.chain_pem ELSE v.chain_pem END,
            root_pem=CASE WHEN v.protected_key='' THEN EXCLUDED.root_pem ELSE v.root_pem END
            WHERE v.leaf_pem=EXCLUDED.leaf_pem AND (v.protected_key='' OR EXCLUDED.protected_key='' OR
                (v.chain_pem=EXCLUDED.chain_pem AND v.root_pem=EXCLUDED.root_pem))
            RETURNING protected_key<>''`, id, c.CertPEM, cert.Chain, cert.Root, cert.Fingerprint, c.Subject, protectedKey).Scan(&managed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrEnrollmentConflict
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO admin_audit(ts,username,action,detail) VALUES(clock_timestamp(),$1,'certificate.https.import',
            jsonb_build_object('assetId',$2::text,'fingerprint',$3::text,'custodyRequested',$4::boolean,'managed',$5::boolean))`,
			actor, id, cert.Fingerprint, protectedKey != "", managed)
		return err
	})
	return managed, err
}
