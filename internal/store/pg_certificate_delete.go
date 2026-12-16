package store

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

var ErrCertificateInUse = errors.New("该证书仍有关联记录")

// DeleteCertificateIfMatch binds a UI confirmation to the certificate displayed.
// Older callers omit the fingerprint but use the same reference checks.
func (p *PG) DeleteCertificateIfMatch(ctx context.Context, name, expected string) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		var raw, kind string
		err := tx.QueryRow(ctx, "SELECT cert_pem,type FROM certificates WHERE name=$1 FOR UPDATE", name).Scan(&raw, &kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		block, _ := pem.Decode([]byte(raw))
		var cert *x509.Certificate
		if block != nil {
			cert, _ = x509.ParseCertificate(block.Bytes)
		}
		if expected != "" && (cert == nil || !strings.EqualFold(expected, fmt.Sprintf("%X", sha256.Sum256(cert.Raw)))) {
			return ErrEnrollmentConflict
		}
		if kind == "https" {
			if _, err := tx.Exec(ctx, "SELECT id FROM https_certificate_assets WHERE inventory_name=$1 FOR UPDATE", name); err != nil {
				return err
			}
			var inUse bool
			err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM https_services s JOIN https_certificate_assets a
                ON a.id=s.certificate_id WHERE a.inventory_name=$1)`, name).Scan(&inUse)
			if err != nil {
				return err
			}
			if inUse {
				return fmt.Errorf("%w：HTTPS 服务正在使用", ErrCertificateInUse)
			}
		}
		if kind == "ca" || cert != nil && cert.IsCA {
			if cert == nil {
				return fmt.Errorf("%w：无法验证 CA 证书", ErrCertificateInUse)
			}
			var reason string
			err = tx.QueryRow(ctx, `SELECT CASE
    WHEN EXISTS(SELECT FROM certificate_templates WHERE profile->>'issuer'=$1) THEN '证书模板正在使用'
    WHEN EXISTS(SELECT FROM settings WHERE section='radius' AND value->>'eap_ca'=$1) THEN 'RADIUS EAP 设置正在使用'
    WHEN EXISTS(SELECT FROM certificate_requests WHERE issuer_digest=$2 AND state IN ('pending','issued')) THEN '有待审批申请或已签发证书'
    WHEN EXISTS(SELECT FROM intermediate_ca_requests WHERE activated_pem='' AND btrim(root_pem,E' \t\r\n')=btrim($3,E' \t\r\n')) THEN '有等待签回的中间 CA'
    WHEN EXISTS(SELECT FROM sites WHERE position(regexp_replace($3,'[[:space:]]','','g') in regexp_replace(settings#>>'{radius_machine,ca_pem}','[[:space:]]','','g'))>0) THEN '站点计算机认证正在使用'
    WHEN EXISTS(SELECT FROM admin_audit a JOIN certificates c ON c.name=$1 WHERE a.action IN ('certificate.sign','node.certificate.issue') AND a.detail->>'ca'=$1 AND a.ts>=c.created_at) THEN '有证书签发记录'
    ELSE '' END`, name, fmt.Sprintf("%X", sha256.Sum256(cert.Raw)), raw).Scan(&reason)
			if err != nil {
				return err
			}
			if reason != "" {
				return fmt.Errorf("%w：%s", ErrCertificateInUse, reason)
			}
			rows, err := tx.Query(ctx, "SELECT cert_pem FROM certificates WHERE name<>$1 AND issuer IN ($1,$2)", name, cert.Subject.String())
			if err != nil {
				return err
			}
			children, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			for _, child := range children {
				b, _ := pem.Decode([]byte(child))
				if b == nil {
					continue
				}
				x, e := x509.ParseCertificate(b.Bytes)
				if e == nil && x.CheckSignatureFrom(cert) == nil {
					return fmt.Errorf("%w：已签发下级 CA 或服务证书", ErrCertificateInUse)
				}
			}
		}
		_, err = tx.Exec(ctx, "DELETE FROM certificates WHERE name=$1", name)
		return err
	})
}
