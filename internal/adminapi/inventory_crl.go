package adminapi

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"halocta/internal/store"
)

type inventoryRevocation struct {
	State     string     `json:"state"`
	Source    string     `json:"source,omitempty"`
	Evidence  string     `json:"evidence,omitempty"`
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
	RevokedAt *time.Time `json:"revokedAt,omitempty"`
	Reason    string     `json:"reason,omitempty"`
}

type issuerList struct {
	view    inventoryRevocation
	entries map[string]x509.RevocationListEntry
}

// Each inventory response uses a single observation time and opens each
// issuer's file at most once. The filename is derived from certificate DER.
type inventoryCRLs struct {
	dir      string
	now      time.Time
	byIssuer map[string]issuerList
}

func newInventoryCRLs(dir string) *inventoryCRLs {
	return &inventoryCRLs{dir: dir, now: time.Now().UTC(), byIssuer: make(map[string]issuerList)}
}

func (lists *inventoryCRLs) readIssuer(issuer *x509.Certificate, digest string) issuerList {
	result := issuerList{view: inventoryRevocation{State: "unknown", Source: issuer.Subject.String() + " · CRL", Evidence: "unavailable"}}
	f, err := os.Open(filepath.Join(lists.dir, digest+".crl"))
	if err != nil {
		return result
	}
	defer f.Close()
	const limit = 16 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return result
	}
	result.view.Evidence = "invalid"
	if len(data) > limit {
		return result
	}
	if block, rest := pem.Decode(data); block != nil {
		if block.Type != "X509 CRL" || len(bytes.TrimSpace(rest)) != 0 {
			return result
		}
		data = block.Bytes
	}
	list, err := x509.ParseRevocationList(data)
	if err != nil || !bytes.Equal(data, list.Raw) || !bytes.Equal(list.RawIssuer, issuer.RawSubject) || list.CheckSignatureFrom(issuer) != nil {
		return result
	}
	if len(list.AuthorityKeyId) > 0 && !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) {
		return result
	}
	// A single direct, complete CRL can be applied without distribution-point
	// scope, indirect issuers or a base/delta merge. Reject other profiles.
	for _, ext := range list.Extensions {
		switch ext.Id.String() {
		case "2.5.29.35", "2.5.29.20": // authority key identifier and CRL number
		default:
			result.view.Evidence = "unsupported"
			return result
		}
	}
	result.view.UpdatedAt = &list.ThisUpdate
	if list.ThisUpdate.After(lists.now) || !list.NextUpdate.After(lists.now) {
		result.view.Evidence = "stale"
		return result
	}
	entries := make(map[string]x509.RevocationListEntry, len(list.RevokedCertificateEntries))
	for _, entry := range list.RevokedCertificateEntries {
		for _, ext := range entry.Extensions {
			switch ext.Id.String() {
			case "2.5.29.21", "2.5.29.24": // reason and invalidity date
			default:
				result.view.Evidence = "unsupported"
				return result
			}
		}
		if entry.ReasonCode == 8 || entry.RevocationTime.After(list.ThisUpdate) {
			return result
		}
		key := entry.SerialNumber.String()
		if _, dup := entries[key]; dup {
			return result
		}
		entries[key] = entry
	}
	result.entries = entries
	result.view.CheckedAt = &lists.now
	result.view.Evidence = "verified"
	return result
}

var crlReasons = map[int]string{1: "keyCompromise", 2: "cACompromise", 3: "affiliationChanged", 4: "superseded", 5: "cessationOfOperation", 6: "certificateHold", 9: "privilegeWithdrawn", 10: "aACompromise"}

func (lists *inventoryCRLs) lookup(leaf *x509.Certificate, issuers []*x509.Certificate) inventoryRevocation {
	unknown := inventoryRevocation{State: "unknown"}
	if lists.dir == "" || leaf == nil {
		return unknown
	}
	for _, issuer := range issuers {
		if issuer == nil || bytes.Equal(issuer.Raw, leaf.Raw) || !bytes.Equal(leaf.RawIssuer, issuer.RawSubject) || leaf.CheckSignatureFrom(issuer) != nil {
			continue
		}
		if len(leaf.AuthorityKeyId) > 0 && !bytes.Equal(leaf.AuthorityKeyId, issuer.SubjectKeyId) {
			continue
		}
		digest := fingerprint(issuer.Raw)
		list, ok := lists.byIssuer[digest]
		if !ok {
			list = lists.readIssuer(issuer, digest)
			lists.byIssuer[digest] = list
		}
		result := list.view
		if list.entries == nil {
			unknown = result
			continue
		}
		result.State = "unlisted"
		if entry, ok := list.entries[leaf.SerialNumber.String()]; ok {
			result.State = "revoked"
			result.RevokedAt = &entry.RevocationTime
			result.Reason = crlReasons[entry.ReasonCode]
		}
		return result
	}
	return unknown
}

func (lists *inventoryCRLs) annotateRequests(rows []store.EnrollmentRecord, metadata map[string]store.HTTPSAssetMetadata) error {
	for i := range rows {
		rec := &rows[i]
		if len(rec.Certificate) == 0 || string(rec.Certificate) == "null" {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(rec.Certificate, &fields); err != nil {
			return err
		}
		if metadata != nil && fields["fingerprint"] != nil {
			var fp string
			if err := json.Unmarshal(fields["fingerprint"], &fp); err != nil {
				return errors.New("invalid stored certificate fingerprint")
			}
			if asset, ok := metadata["internal:"+fp]; ok {
				fields["assetId"], _ = json.Marshal(asset.ID)
				fields["managed"], _ = json.Marshal(asset.HasKey)
				fields["services"], _ = json.Marshal(asset.Services)
			}
		}
		var leaf, issuer *x509.Certificate
		if lists.dir != "" {
			leaf, _ = parsePublicCertificate(rec.CertPEM)
			issuer, _ = parsePublicCertificate(rec.ChainPEM)
			if issuer != nil && fingerprint(issuer.Raw) != rec.IssuerDigest {
				issuer = nil
			}
		}
		status, err := json.Marshal(lists.lookup(leaf, []*x509.Certificate{issuer}))
		if err != nil {
			return err
		}
		fields["revocation"] = status
		rec.Certificate, err = json.Marshal(fields)
		if err != nil {
			return err
		}
	}
	return nil
}
