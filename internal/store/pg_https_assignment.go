package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type HTTPSBinding struct {
	Service              string   `json:"service"`
	Generation           int64    `json:"generation"`
	CurrentRequestID     string   `json:"currentRequestId"`
	CurrentCertificateID string   `json:"currentCertificateId"`
	CurrentVersion       int      `json:"currentVersion"`
	Names                []string `json:"names"`
}

// TLS material read only by the management API, never serialized as a response.
type HTTPSIssuedCertificate struct {
	ID, Leaf, Chain, IssuerDigest, Fingerprint string
	Source, RequestID, Root                    string
	Version                                    int
	HasKey                                     bool
}

func httpsBinding(ctx context.Context, tx pgx.Tx, service string) (HTTPSBinding, error) {
	state := HTTPSBinding{Service: service}
	err := tx.QueryRow(ctx, `SELECT s.generation,coalesce(v.request_id,''),coalesce(s.certificate_id,''),
        coalesce(s.certificate_version,0),ARRAY(
        SELECT DISTINCT verify_name FROM https_service_members WHERE service=$1 ORDER BY verify_name)
        FROM https_services s LEFT JOIN https_certificate_versions v ON (v.asset_id,v.version)=(s.certificate_id,s.certificate_version)
        WHERE s.name=$1 AND EXISTS(SELECT FROM https_service_members WHERE service=$1)`, service).
		Scan(&state.Generation, &state.CurrentRequestID, &state.CurrentCertificateID, &state.CurrentVersion, &state.Names)
	return state, err
}

// Historical service-bound credentials stay in their original service. A
// manual CSR key supplied at assignment stays with that single service.
const httpsEligibleFrom = ` FROM https_certificate_assets a
    JOIN LATERAL (SELECT * FROM https_certificate_versions WHERE asset_id=a.id ORDER BY version DESC LIMIT 1) v ON true
    JOIN https_services s ON s.name=$1
    WHERE v.service_scope IN ('',s.name)
    AND (a.source='internal' OR v.protected_key LIKE 'ENC1:%')
    AND NOT EXISTS (SELECT FROM https_certificate_versions blocked WHERE blocked.fingerprint=v.fingerprint AND blocked.revoked) `

const httpsProtectedKey = `COALESCE(NULLIF(v.protected_key,''),
    CASE WHEN (s.certificate_id,s.certificate_version)=(v.asset_id,v.version) THEN s.key_blob ELSE '' END)`
const httpsPublicFields = `v.asset_id,v.leaf_pem,v.chain_pem,v.issuer_digest,v.fingerprint,a.source,coalesce(v.request_id,''),v.root_pem,v.version`

func (p *PG) HTTPSCertificateChoices(ctx context.Context, service string) (state HTTPSBinding, certificates []HTTPSIssuedCertificate, err error) {
	err = pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var err error
		state, err = httpsBinding(ctx, tx, service)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, "SELECT "+httpsPublicFields+","+httpsProtectedKey+" LIKE 'ENC1:%'"+httpsEligibleFrom+" ORDER BY v.display_name,v.asset_id", service)
		if err != nil {
			return err
		}
		certificates, err = pgx.CollectRows(rows, pgx.RowToStructByPos[HTTPSIssuedCertificate])
		return err
	})
	return
}

func (p *PG) AssignHTTPSCertificate(ctx context.Context, service, id, actor string, expected int64,
	protect func(HTTPSBinding, HTTPSIssuedCertificate, string) (string, error)) (generation int64, err error) {
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// Renewal locks the same asset before notifying its services. This also
		// covers a service selecting the asset for the first time during renewal.
		var asset string
		err := tx.QueryRow(ctx, `SELECT id FROM https_certificate_assets
            WHERE id=$1 OR id=(SELECT asset_id FROM https_certificate_versions WHERE request_id=$1) FOR SHARE`, id).Scan(&asset)
		if err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "SELECT 1 FROM https_services WHERE name=$1 FOR UPDATE", service); err != nil {
			return err
		}
		state, err := httpsBinding(ctx, tx, service)
		if err != nil {
			return err
		}
		var cert HTTPSIssuedCertificate
		var stored string
		if err = tx.QueryRow(ctx, "SELECT "+httpsPublicFields+","+httpsProtectedKey+httpsEligibleFrom+" AND a.id=$2 AND (a.id=$3 OR v.request_id=$3)", service, asset, id).
			Scan(&cert.ID, &cert.Leaf, &cert.Chain, &cert.IssuerDigest, &cert.Fingerprint, &cert.Source, &cert.RequestID, &cert.Root, &cert.Version, &stored); err != nil {
			return err
		}
		current := state.CurrentCertificateID == asset && state.CurrentVersion == cert.Version
		if expected > state.Generation || (expected != state.Generation && !current) {
			return ErrEnrollmentConflict
		}
		cert.HasKey = stored != ""
		blob, err := protect(state, cert, stored)
		if err != nil {
			return err
		}
		if current && stored != "" {
			generation = state.Generation
			return nil
		}
		err = tx.QueryRow(ctx, `UPDATE https_services SET generation=generation+1,
            certificate_id=$2,certificate_version=$3,request_id=nullif($4,''),key_blob=$5
            WHERE name=$1 RETURNING generation`, service, asset, cert.Version, cert.RequestID, blob).Scan(&generation)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO admin_audit(ts,username,action,detail) VALUES (clock_timestamp(),$1,'certificate.service.assign',
            jsonb_build_object('service',$2::text,'id',$3::text,'previous',$4::text,'generation',$5::bigint,'fingerprint',$6::text,'requestId',$7::text))`,
			actor, service, asset, state.CurrentCertificateID, generation, cert.Fingerprint, cert.RequestID)
		return err
	})
	return
}
