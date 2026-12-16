package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

type HTTPSMember struct {
	CertificateID       string     `json:"certificateId"`
	AttemptedGeneration int64      `json:"attemptedGeneration"`
	FailureCode         string     `json:"failureCode"`
	Subject             string     `json:"subject"`
	Issuer              string     `json:"issuer"`
	Port                int        `json:"port"`
	Pending             bool       `json:"pending"`
	ExpectedSubject     string     `json:"expectedSubject"`
	Service             string     `json:"service"`
	Node                string     `json:"node"`
	VerifyName          string     `json:"verifyName"`
	Seen                time.Time  `json:"seen"`
	Generation          int64      `json:"generation"`
	Desired             int64      `json:"desired"`
	Observed            string     `json:"observed"`
	Expected            string     `json:"expected"`
	Expires             *time.Time `json:"expires,omitempty"`
	Result              string     `json:"result"`
}

func (p *PG) HTTPSMembers(ctx context.Context) ([]HTTPSMember, error) {
	rows, err := p.pool.Query(ctx, `SELECT coalesce(s.certificate_id,''),m.attempted_generation,m.failure_code,
 m.subject,m.issuer,m.port,EXISTS(SELECT 1 FROM certificate_requests q WHERE q.state='pending' AND q.draft->>'delivery'=m.service),
 coalesce(v.display_name,''),m.service,m.node,m.verify_name,m.seen_at,m.generation,s.generation,m.observed,coalesce(v.fingerprint,''),m.expires,m.result
 FROM https_service_members m JOIN https_services s ON s.name=m.service
 LEFT JOIN https_certificate_versions v ON (v.asset_id,v.version)=(s.certificate_id,s.certificate_version) ORDER BY m.service,m.node`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[HTTPSMember])
}

type HTTPSPlan struct {
	Generation  int64  `json:"generation"`
	Chain       string `json:"chain,omitempty"`
	KeyBlob     string `json:"-"`
	Key         string `json:"key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

func (p *PG) HTTPSPlan(ctx context.Context, service, node, name string, previous int64) (v HTTPSPlan, err error) {
	err = pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, e := tx.Exec(ctx, "INSERT INTO https_services(name) VALUES($1) ON CONFLICT DO NOTHING", service); e != nil {
			return e
		}
		// Serialize membership changes with binding validation.
		if _, e := tx.Exec(ctx, "SELECT 1 FROM https_services WHERE name=$1 FOR SHARE", service); e != nil {
			return e
		}
		if _, e := tx.Exec(ctx, `INSERT INTO https_service_members(service,node,verify_name) VALUES($1,$2,$3)
 ON CONFLICT(service,node) DO UPDATE SET verify_name=EXCLUDED.verify_name,
    observed='',subject='',issuer='',expires=NULL,result='idle',generation=0,attempted_generation=0,failure_code=''
 WHERE https_service_members.verify_name IS DISTINCT FROM EXCLUDED.verify_name`, service, node, name); e != nil {
			return e
		}
		return tx.QueryRow(ctx, `SELECT s.generation,COALESCE(v.fingerprint,''),
 CASE WHEN s.generation=$2 THEN '' ELSE COALESCE(v.leaf_pem||v.chain_pem,'') END,
 CASE WHEN s.generation=$2 THEN '' ELSE s.key_blob END
 FROM https_services s LEFT JOIN https_certificate_versions v ON (v.asset_id,v.version)=(s.certificate_id,s.certificate_version) WHERE s.name=$1`, service, previous).Scan(&v.Generation, &v.Fingerprint, &v.Chain, &v.KeyBlob)
	})
	return
}
func (p *PG) HTTPSReport(ctx context.Context, service, node, name string, generation int64, observed, result string, expires *time.Time, subject, issuer string, port int) error {
	return p.HTTPSReportResult(ctx, service, node, name, generation, observed, result, expires, subject, issuer, port, generation, "")
}

func (p *PG) HTTPSReportResult(ctx context.Context, service, node, name string, generation int64, observed, result string, expires *time.Time, subject, issuer string, port int, attemptedGeneration int64, failureCode string) error {
	tag, err := p.pool.Exec(ctx, `UPDATE https_service_members SET generation=$3,observed=$4,result=$5,expires=$6,
        subject=$7,issuer=$8,port=$9,seen_at=now(),attempted_generation=$11,failure_code=$12
        WHERE service=$1 AND node=$2 AND verify_name=$10`, service, node, generation, observed, result, expires, subject, issuer, port, name, attemptedGeneration, failureCode)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrEnrollmentConflict
	}
	return err
}

// ManagementHTTPSLeaf returns only the public leaf of the assigned certificate
// observed on the management listener. Pending assignments are not live.
func (p *PG) ManagementHTTPSLeaf(ctx context.Context) (string, error) {
	var leaf string
	err := p.pool.QueryRow(ctx, `SELECT COALESCE((
 SELECT v.leaf_pem FROM https_services s
 JOIN https_certificate_versions v ON (s.certificate_id,s.certificate_version)=(v.asset_id,v.version)
 WHERE s.name='management-https' AND NOT v.revoked AND EXISTS (
 SELECT FROM https_service_members m WHERE m.service=s.name AND m.generation=s.generation
 AND m.observed=v.fingerprint AND m.result='applied' AND m.expires>now())
 ),'')`).Scan(&leaf)
	return leaf, err
}
