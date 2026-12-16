package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Keep the first approval's template revision and issuer pinned. A successor's
// deterministic ID gives each issued certificate at most one renewal across nodes.
const dueHTTPS = `
 FROM certificate_requests r
 JOIN certificate_templates t ON t.name=r.template_name AND t.revision=r.revision
 JOIN certificates c ON c.name=t.profile->>'issuer'
 JOIN admin_accounts a ON a.username=r.requester
 WHERE r.state='issued' AND t.profile->>'scenario'='https'
 AND t.profile->>'autoRenew'='true'
 AND (r.owner_name=r.requester OR EXISTS (SELECT 1 FROM users u WHERE u.username=r.owner_name AND NOT u.disabled))
 AND COALESCE(r.certificate->>'status','') <> 'revoked'
 AND (r.certificate->>'end')::timestamptz > now()
 AND (r.certificate->>'end')::timestamptz <= now() + (t.profile->>'renew')::int * interval '1 day'
 AND c.not_after > (r.certificate->>'end')::timestamptz + interval '1 second'
 AND NOT EXISTS (SELECT 1 FROM certificate_requests next WHERE next.id='REN-'||md5(r.id))`

func (p *PG) DueHTTPSRenewals(ctx context.Context) ([]string, error) {
	rows, err := p.pool.Query(ctx, "SELECT r.id "+dueHTTPS+" ORDER BY r.created_at")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (p *PG) RenewHTTPS(ctx context.Context, id string, sign func(*EnrollmentRecord, EnrollmentProfile, string, string) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var profile EnrollmentProfile
		var revision int
		var public, key, successor string
		err := tx.QueryRow(ctx, "SELECT t.profile,t.revision,c.cert_pem,COALESCE(c.key_pem,''),'REN-'||md5(r.id) "+dueHTTPS+" AND r.id=$1 FOR UPDATE OF r FOR SHARE OF t,c,a", id).Scan(&profile, &revision, &public, &key, &successor)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		rec, err := scanEnrollment(tx.QueryRow(ctx, "SELECT "+enrollmentColumns+" FROM certificate_requests WHERE id=$1", id))
		if err != nil {
			return err
		}
		profile.Revision = revision
		now := time.Now().UTC()
		rec.ID = successor
		rec.Created = now
		rec.Reviewed = &now
		rec.Reviewer = "Halocta Auth Auto Renewal"
		if err = sign(&rec, profile, public, key); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO certificate_requests(id,requester,owner_name,created_at,template_name,revision,issuer_digest,draft,csr,state,reviewer,reviewed_at,certificate,cert_pem,chain_pem,service_key)
   VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,'issued',$10,$4,$11,$12,$13,(SELECT service_key FROM certificate_requests WHERE id=$14)) ON CONFLICT(id) DO NOTHING`, rec.ID, rec.Requester, rec.Owner, rec.Created, rec.Template, rec.Revision, rec.IssuerDigest, rec.Draft, rec.CSR, rec.Reviewer, rec.Certificate, rec.CertPEM, rec.ChainPEM, id)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if _, err = tx.Exec(ctx, `UPDATE https_services s SET request_id=next.request_id,certificate_version=next.version,generation=s.generation+1
            FROM https_certificate_versions prev JOIN https_certificate_versions next ON next.asset_id=prev.asset_id
            WHERE prev.request_id=$2 AND next.request_id=$1
            AND (s.certificate_id,s.certificate_version)=(prev.asset_id,prev.version)`, rec.ID, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO admin_audit(username,action,detail) VALUES($1,'certificate.renew',jsonb_build_object('previous',$2::text,'id',$3::text))`, rec.Reviewer, id, rec.ID)
		return err
	})
}
