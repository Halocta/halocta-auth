package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrEnrollmentConflict = errors.New("record already exists or has changed; reload and retry")

type EnrollmentProfile struct {
	Organization string   `json:"organization,omitempty"`
	OrgUnit      string   `json:"orgUnit,omitempty"`
	Name         string   `json:"name"`
	Revision     int      `json:"revision"`
	Purpose      string   `json:"purpose"`
	Scenario     string   `json:"scenario"`
	Identity     string   `json:"identity"`
	Issuer       string   `json:"issuer"`
	Key          string   `json:"key"`
	AllowedKeys  []string `json:"allowedKeys"`
	Signature    string   `json:"signature"`
	Functions    []string `json:"functions"`
	DNS          []string `json:"dnsNames,omitempty"`
	IPs          []string `json:"ipAddresses,omitempty"`
	Enrollment   string   `json:"enrollment"`
	Days         int      `json:"days"`
	AutoRenew    bool     `json:"autoRenew,omitempty"`
	Renew        int      `json:"renew"`
}

type EnrollmentRecord struct {
	HoldKey      bool            `json:"-"`
	Delivery     string          `json:"-"`
	ID           string          `json:"id"`
	Requester    string          `json:"requester"`
	Owner        string          `json:"-"`
	Created      time.Time       `json:"at"`
	Template     string          `json:"-"`
	Revision     int             `json:"revision"`
	IssuerDigest string          `json:"-"`
	Draft        json.RawMessage `json:"draft"`
	CSR          string          `json:"-"`
	State        string          `json:"state"`
	Reviewer     string          `json:"reviewer,omitempty"`
	Reviewed     *time.Time      `json:"reviewedAt,omitempty"`
	Reason       string          `json:"reason,omitempty"`
	Certificate  json.RawMessage `json:"certificate,omitempty"`
	CertPEM      string          `json:"-"`
	ChainPEM     string          `json:"-"`
}

func (p *PG) EnrollmentProfiles(ctx context.Context) ([]EnrollmentProfile, error) {
	rows, err := p.pool.Query(ctx, "SELECT profile,revision FROM certificate_templates ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnrollmentProfile{}
	for rows.Next() {
		var v EnrollmentProfile
		var rev int
		if err := rows.Scan(&v, &rev); err != nil {
			return nil, err
		}
		v.Revision = rev
		out = append(out, v)
	}
	return out, rows.Err()
}
func (p *PG) SaveEnrollmentProfile(ctx context.Context, v EnrollmentProfile) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var found string
		if err := tx.QueryRow(ctx, "SELECT name FROM certificates WHERE name=$1 FOR SHARE", v.Issuer).Scan(&found); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrEnrollmentConflict
			}
			return err
		}
		var n int64
		if v.Revision == 0 {
			tag, err := tx.Exec(ctx, "INSERT INTO certificate_templates(name,revision,profile) VALUES($1,1,$2) ON CONFLICT DO NOTHING", v.Name, v)
			if err != nil {
				return err
			}
			n = tag.RowsAffected()
		} else {
			tag, err := tx.Exec(ctx, "UPDATE certificate_templates SET profile=$2,revision=revision+1 WHERE name=$1 AND revision=$3", v.Name, v, v.Revision)
			if err != nil {
				return err
			}
			n = tag.RowsAffected()
		}
		if n != 1 {
			return ErrEnrollmentConflict
		}
		return nil
	})
}
func (p *PG) EnrollmentProfile(ctx context.Context, name string) (EnrollmentProfile, error) {
	var v EnrollmentProfile
	var rev int
	err := p.pool.QueryRow(ctx, "SELECT profile,revision FROM certificate_templates WHERE name=$1", name).Scan(&v, &rev)
	v.Revision = rev
	return v, err
}
func (p *PG) PrepareEnrollment(ctx context.Context, digest, actor, owner string, profile EnrollmentProfile, delivery, keyBlob string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "DELETE FROM certificate_preparations WHERE expires_at<=now()"); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO certificate_preparations(digest,requester,owner_name,template_name,revision,delivery,service_key) VALUES($1,$2,$3,$4,$5,$6,$7)", digest, actor, owner, profile.Name, profile.Revision, delivery, keyBlob)
		return err
	})
}
func (p *PG) SubmitEnrollment(ctx context.Context, r *EnrollmentRecord, prepared string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		// A retry with the same request ID waits for the first transaction.
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", r.ID); err != nil {
			return err
		}
		prior, err := scanEnrollment(tx.QueryRow(ctx, "SELECT "+enrollmentColumns+" FROM certificate_requests WHERE id=$1", r.ID))
		if err == nil {
			var equal bool
			if e := tx.QueryRow(ctx, "SELECT ($1::jsonb - 'deliveryGeneration')=$2::jsonb", prior.Draft, r.Draft).Scan(&equal); e != nil {
				return e
			}
			if !equal || prior.Requester != r.Requester || prior.CSR != r.CSR || prior.Revision != r.Revision {
				return ErrEnrollmentConflict
			}
			*r = prior
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var keyBlob string
		if prepared != "" {
			err := tx.QueryRow(ctx, "DELETE FROM certificate_preparations WHERE digest=$1 AND requester=$2 AND owner_name=$3 AND template_name=$4 AND revision=$5 AND delivery=$6 AND expires_at>now() AND (service_key<>'')=$7 RETURNING service_key", prepared, r.Requester, r.Owner, r.Template, r.Revision, r.Delivery, r.Delivery != "" || r.HoldKey).Scan(&keyBlob)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrEnrollmentConflict
			}
			if err != nil {
				return err
			}
		}
		var generation *int64
		if r.Delivery != "" {
			var g int64
			if err := tx.QueryRow(ctx, "SELECT generation FROM https_services WHERE name=$1 FOR SHARE", r.Delivery).Scan(&g); err != nil {
				return err
			}
			generation = &g
		}
		return tx.QueryRow(ctx, `INSERT INTO certificate_requests(id,requester,owner_name,created_at,template_name,revision,issuer_digest,draft,csr,service_key)
        SELECT $1,$2,$3,now(),name,revision,$4,CASE WHEN $10::bigint IS NULL THEN $5::jsonb ELSE jsonb_set($5::jsonb,'{deliveryGeneration}',to_jsonb($10::bigint)) END,$6,$9 FROM certificate_templates WHERE name=$7 AND revision=$8 RETURNING created_at`, r.ID, r.Requester, r.Owner, r.IssuerDigest, r.Draft, r.CSR, r.Template, r.Revision, keyBlob, generation).Scan(&r.Created)
	})
}

const enrollmentColumns = "id,requester,owner_name,created_at,template_name,revision,issuer_digest,draft,csr,state,reviewer,reviewed_at,reason,certificate,cert_pem,chain_pem"

func scanEnrollment(row pgx.Row) (EnrollmentRecord, error) {
	var r EnrollmentRecord
	err := row.Scan(&r.ID, &r.Requester, &r.Owner, &r.Created, &r.Template, &r.Revision, &r.IssuerDigest, &r.Draft, &r.CSR, &r.State, &r.Reviewer, &r.Reviewed, &r.Reason, &r.Certificate, &r.CertPEM, &r.ChainPEM)
	return r, err
}
func (p *PG) Enrollments(ctx context.Context, actor string, admin bool) ([]EnrollmentRecord, error) {
	rows, err := p.pool.Query(ctx, "SELECT "+enrollmentColumns+" FROM certificate_requests WHERE $1 OR requester=$2 OR owner_name=$2 ORDER BY created_at DESC", admin, actor)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []EnrollmentRecord{}
	for rows.Next() {
		r, e := scanEnrollment(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (p *PG) Enrollment(ctx context.Context, id string) (EnrollmentRecord, error) {
	return scanEnrollment(p.pool.QueryRow(ctx, "SELECT "+enrollmentColumns+" FROM certificate_requests WHERE id=$1", id))
}

// Lock the request, template and issuing CA through the decision commit.
func (p *PG) DecideEnrollment(ctx context.Context, id string, fn func(*EnrollmentRecord, EnrollmentProfile, string, string) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		r, err := scanEnrollment(tx.QueryRow(ctx, "SELECT "+enrollmentColumns+" FROM certificate_requests WHERE id=$1 FOR UPDATE", id))
		if err != nil {
			return err
		}
		var v EnrollmentProfile
		var rev int
		if err := tx.QueryRow(ctx, "SELECT profile,revision FROM certificate_templates WHERE name=$1 FOR SHARE", r.Template).Scan(&v, &rev); err != nil {
			return err
		}
		v.Revision = rev
		var cert, key string
		err = tx.QueryRow(ctx, "SELECT cert_pem,COALESCE(key_pem,'') FROM certificates WHERE name=$1 FOR SHARE", v.Issuer).Scan(&cert, &key)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err = fn(&r, v, cert, key); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "UPDATE certificate_requests SET state=$2, reviewer=$3,reviewed_at=$4,reason=$5,certificate=$6,cert_pem=$7,chain_pem=$8 WHERE id=$1", id, r.State, r.Reviewer, r.Reviewed, r.Reason, r.Certificate, r.CertPEM, r.ChainPEM)
		if err != nil {
			return err
		}
		if r.State != "issued" {
			_, err = tx.Exec(ctx, "UPDATE certificate_requests SET service_key='' WHERE id=$1 AND service_key<>''", id)
			return err
		}
		var draft struct {
			Delivery           string
			DeliveryGeneration *int64
		}
		if err = json.Unmarshal(r.Draft, &draft); err != nil {
			return err
		}
		if draft.Delivery == "" {
			return nil
		}
		// An intervening manual selection wins over an earlier renewal request.
		// Old pending requests have no captured generation. Serialize with manual
		// selections before checking their audit entry in a fresh statement.
		var generation int64
		if err = tx.QueryRow(ctx, "SELECT generation FROM https_services WHERE name=$1 FOR UPDATE", draft.Delivery).Scan(&generation); err != nil {
			return err
		}
		if draft.DeliveryGeneration != nil && generation != *draft.DeliveryGeneration {
			return nil
		}
		_, err = tx.Exec(ctx, `UPDATE https_services s SET generation=s.generation+1,request_id=r.id,key_blob=r.service_key
            FROM certificate_requests r WHERE r.id=$1 AND s.name=$2 AND r.service_key<>''
            AND ($3 OR NOT EXISTS(SELECT FROM admin_audit a WHERE a.action='certificate.service.assign'
               AND a.detail->>'service'=s.name AND a.ts>=r.created_at))`, id, draft.Delivery, draft.DeliveryGeneration != nil)
		return err
	})
}
func (p *PG) InsertAuthority(ctx context.Context, c CertRecord) error {
	tag, e := p.pool.Exec(ctx, `INSERT INTO certificates(name,type,subject,issuer,not_after,cert_pem,key_pem) VALUES($1,'ca',$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, c.Name, c.Subject, c.Issuer, c.NotAfter, c.CertPEM, c.KeyPEM)
	if e == nil && tag.RowsAffected() != 1 {
		return ErrEnrollmentConflict
	}
	return e
}

func (p *PG) RecordServiceCertificate(ctx context.Context, c CertRecord) error {
	tag, err := p.pool.Exec(ctx, `INSERT INTO certificates(name,type,subject,issuer,not_after,cert_pem) VALUES($1,'https',$2,$3,$4,$5)
 ON CONFLICT(name) DO UPDATE SET not_after=EXCLUDED.not_after
 WHERE certificates.type='https' AND certificates.cert_pem=EXCLUDED.cert_pem AND COALESCE(certificates.key_pem,'')=''`, c.Name, c.Subject, c.Issuer, c.NotAfter, c.CertPEM)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrEnrollmentConflict
	}
	return err
}
