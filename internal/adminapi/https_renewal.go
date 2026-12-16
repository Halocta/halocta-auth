package adminapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"time"

	"halocta/internal/store"
)

// Issue new public certificates. The TLS endpoint retains its own private key.
func (s *Server) RunHTTPSRenewals(ctx context.Context, db *store.PG) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for ctx.Err() == nil {
		// Share the management maintenance tick even when sites send no packets.
		prune, cancel := context.WithTimeout(ctx, time.Minute)
		if err := db.PruneDHCP(prune); err != nil && ctx.Err() == nil {
			s.Log.Warn("expire DHCP observations", "err", err)
		}
		cancel()
		ids, err := db.DueHTTPSRenewals(ctx)
		if err != nil {
			s.Log.Warn("scan HTTPS renewals", "err", err)
		}
		for _, id := range ids {
			err = db.RenewHTTPS(ctx, id, s.renewHTTPSCertificate)
			if err != nil {
				s.Log.Warn("renew HTTPS certificate", "request", id, "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) renewHTTPSCertificate(rec *store.EnrollmentRecord, p store.EnrollmentProfile, public, key string) error {
	if s.InventoryCRLDir != "" {
		leaf, err := parsePublicCertificate(rec.CertPEM)
		if err != nil {
			return fmt.Errorf("cannot read previous HTTPS certificate: %w", err)
		}
		issuer, err := parsePublicCertificate(public)
		if err != nil {
			return fmt.Errorf("cannot read HTTPS issuer: %w", err)
		}
		status := newInventoryCRLs(s.InventoryCRLDir).lookup(leaf, []*x509.Certificate{issuer})
		if status.State != "unlisted" {
			return fmt.Errorf("HTTPS renewal blocked by issuer CRL: %s (%s)", status.State, status.Evidence)
		}
	}
	var draft requestDraft
	if err := json.Unmarshal(rec.Draft, &draft); err != nil {
		return err
	}
	return s.signEnrollment(rec, p, draft, public, key, rec.Reviewer, rec.Created)
}
