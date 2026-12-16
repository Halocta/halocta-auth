package store

import (
	"context"

	"github.com/jackc/pgx/v5"
)

type IntermediateRequest struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Root string `json:"root"`
	CSR  string `json:"csr"`
}

func (p *PG) PendingIntermediateCAs(ctx context.Context) ([]IntermediateRequest, error) {
	rows, err := p.pool.Query(ctx, "SELECT id::text,name,root_pem,csr FROM intermediate_ca_requests WHERE activated_pem='' ORDER BY created_at")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[IntermediateRequest])
}

func (p *PG) CreateIntermediateCA(ctx context.Context, r *IntermediateRequest, rootName, encrypted string) error {
	err := p.pool.QueryRow(ctx, `INSERT INTO intermediate_ca_requests(name,root_pem,csr,encrypted_key)
 SELECT $1,$2,$3,$4 WHERE NOT EXISTS(SELECT FROM certificates WHERE name=$1 OR (name=$5 AND (cert_pem<>$2 OR coalesce(key_pem,'')<>'')))
 ON CONFLICT DO NOTHING RETURNING id::text`, r.Name, r.Root, r.CSR, encrypted, rootName).Scan(&r.ID)
	if err == pgx.ErrNoRows {
		return ErrEnrollmentConflict
	}
	return err
}
func (p *PG) CancelIntermediateCA(ctx context.Context, id string) error {
	tag, err := p.pool.Exec(ctx, "DELETE FROM intermediate_ca_requests WHERE id=$1 AND activated_pem=''", id)
	if err == nil && tag.RowsAffected() != 1 {
		return ErrEnrollmentConflict
	}
	return err
}

// Validate against the original CSR and pinned root while holding the request
// lock; publish both public certificates and move the encrypted signer atomically.
func (p *PG) ActivateIntermediateCA(ctx context.Context, id, signed string, validate func(IntermediateRequest, string) (CertRecord, CertRecord, error)) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var r IntermediateRequest
		var encrypted, active string
		err := tx.QueryRow(ctx, "SELECT id::text,name,root_pem,csr,encrypted_key,activated_pem FROM intermediate_ca_requests WHERE id=$1 FOR UPDATE", id).Scan(&r.ID, &r.Name, &r.Root, &r.CSR, &encrypted, &active)
		if err != nil {
			return err
		}
		if active != "" {
			if active == signed {
				var present bool
				if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT FROM certificates WHERE name=$1 AND cert_pem=$2 AND coalesce(key_pem,'')<>'')", r.Name, signed).Scan(&present); err != nil {
					return err
				}
				if present {
					return nil
				}
			}
			return ErrEnrollmentConflict
		}
		root, intermediate, err := validate(r, encrypted)
		if err != nil {
			return err
		}
		const insert = `INSERT INTO certificates(name,type,subject,issuer,not_after,cert_pem,key_pem)
 VALUES($1,'ca',$2,$3,$4,$5,$6) ON CONFLICT(name) DO NOTHING`
		tag, err := tx.Exec(ctx, insert, root.Name, root.Subject, root.Issuer, root.NotAfter, root.CertPEM, "")
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var matches bool
			if err = tx.QueryRow(ctx, "SELECT cert_pem=$2 AND coalesce(key_pem,'')='' FROM certificates WHERE name=$1 FOR SHARE", root.Name, root.CertPEM).Scan(&matches); err != nil {
				return err
			}
			if !matches {
				return ErrEnrollmentConflict
			}
		}
		tag, err = tx.Exec(ctx, insert, intermediate.Name, intermediate.Subject, intermediate.Issuer, intermediate.NotAfter, intermediate.CertPEM, encrypted)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrEnrollmentConflict
		}
		_, err = tx.Exec(ctx, "UPDATE intermediate_ca_requests SET encrypted_key='',activated_pem=$2 WHERE id=$1", id, signed)
		return err
	})
}
