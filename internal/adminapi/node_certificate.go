package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"halocta/internal/freeradius"
	"halocta/internal/store"
)

type radiusEAPSettings struct {
	CA    string   `json:"eap_ca"`
	Names []string `json:"eap_server_names"`
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func radiusDNSName(value string) (string, bool) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
	if len(name) > 253 || net.ParseIP(name) != nil {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return "", false
		}
	}
	return name, true
}

func parseRadiusEAPSettings(raw json.RawMessage) (radiusEAPSettings, error) {
	var settings radiusEAPSettings
	if err := json.Unmarshal(raw, &settings); err != nil {
		return settings, err
	}
	if len(settings.Names) > 32 {
		return settings, errors.New("eap_server_names allows up to 32 DNS names")
	}
	for i, value := range settings.Names {
		name, ok := radiusDNSName(value)
		if !ok {
			return settings, errors.New("eap_server_names must contain DNS names without wildcards")
		}
		settings.Names[i] = name
	}
	settings.CA = strings.TrimSpace(settings.CA)
	return settings, nil
}

const radiusMinCAValidity = time.Hour

func (s *Server) radiusCertificateCA(ctx context.Context) (*x509.Certificate, string, radiusEAPSettings, error) {
	st := s.settingStore()
	if st == nil {
		return nil, "", radiusEAPSettings{}, errors.New("RADIUS settings are unavailable")
	}
	raw, err := st.GetSetting(ctx, "radius")
	if errors.Is(err, store.ErrNotFound) {
		return nil, "", radiusEAPSettings{}, errors.New("configure eap_ca in RADIUS settings")
	}
	if err != nil {
		return nil, "", radiusEAPSettings{}, errors.New("RADIUS settings could not be read")
	}
	settings, err := parseRadiusEAPSettings(raw)
	if err != nil {
		return nil, "", settings, errors.New("RADIUS EAP settings are invalid")
	}
	if settings.CA == "" {
		return nil, "", settings, errors.New("configure eap_ca in RADIUS settings")
	}
	ca, keyBlob, err := s.storedCA(ctx, settings.CA)
	if err != nil || keyBlob == "" {
		return nil, "", settings, errors.New("configured EAP CA or its signing key is unavailable")
	}
	now := time.Now()
	if now.Before(ca.NotBefore) || ca.NotAfter.Sub(now) < radiusMinCAValidity || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, "", settings, errors.New("configured EAP CA is outside its signing validity")
	}
	return ca, keyBlob, settings, nil
}

func radiusCertificateConfig(n store.Node, ca *x509.Certificate, settings radiusEAPSettings) freeradius.CertificateConfig {
	names := append(slices.Clone(settings.Names), n.ID)
	if name, ok := radiusDNSName(n.Name); ok {
		names = append(names, name)
	}
	slices.Sort(names)
	return freeradius.CertificateConfig{
		CAFingerprint: freeradius.CertificateFingerprint(ca), DNSNames: slices.Compact(names),
	}
}

func (s *Server) handleNodeCertificate(w http.ResponseWriter, r *http.Request) {
	n := nodeOf(r)
	if !slices.Contains(n.Services, "radius") {
		writeErr(w, http.StatusForbidden, "node does not run RADIUS")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		CSR string `json:"csr_pem"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid CSR request")
		return
	}
	block, rest := pem.Decode([]byte(req.CSR))
	if block == nil || block.Type != "CERTIFICATE REQUEST" || strings.TrimSpace(string(rest)) != "" {
		writeErr(w, http.StatusBadRequest, "expected one PEM certificate request")
		return
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.Subject.CommonName != n.ID || csr.CheckSignature() != nil {
		writeErr(w, http.StatusBadRequest, "CSR signature or node identity is invalid")
		return
	}
	publicKey, ok := csr.PublicKey.(*rsa.PublicKey)
	if !ok || publicKey.N.BitLen() < 2048 || publicKey.N.BitLen() > 4096 {
		writeErr(w, http.StatusBadRequest, "CSR requires an RSA key of 2048 to 4096 bits")
		return
	}
	ca, keyBlob, settings, err := s.radiusCertificateCA(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	certStore, ok := s.Store.(interface {
		UpsertNodeCertificate(context.Context, store.CertRecord) error
		GetCertKey(context.Context, string) (string, string, error)
	})
	if !ok {
		writeErr(w, http.StatusNotImplemented, "node certificate store is unavailable")
		return
	}
	names := radiusCertificateConfig(n, ca, settings).DNSNames
	name := "node:" + n.ID
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	now := time.Now()
	// A retry after a lost HTTP response can return the existing certificate.
	if previous, _, err := certStore.GetCertKey(r.Context(), name); err == nil {
		leaf, err := freeradius.ParseCertificate([]byte(previous))
		if err == nil && leaf.Subject.CommonName == n.ID && !now.Before(leaf.NotBefore) &&
			publicKey.Equal(leaf.PublicKey) && slices.Equal(names, leaf.DNSNames) &&
			slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) &&
			leaf.CheckSignatureFrom(ca) == nil && !freeradius.CertificateNeedsRenewal(leaf, now) {
			writeJSON(w, http.StatusOK, freeradius.CertificateBundle{ServerPEM: previous, CAPEM: caPEM})
			return
		}
	}
	caKey, err := s.caSigningKey(ca, keyBlob)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "configured EAP CA signing key is unusable")
		return
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "certificate serial generation failed")
		return
	}
	expires := now.AddDate(0, 0, 90)
	if expires.After(ca.NotAfter) {
		expires = ca.NotAfter
	}
	leaf := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: n.ID}, DNSNames: names,
		NotBefore: now.Add(-5 * time.Minute), NotAfter: expires, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, publicKey, caKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "certificate signing failed")
		return
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err := certStore.UpsertNodeCertificate(r.Context(), store.CertRecord{
		Name: name, Type: "node", Subject: leaf.Subject.String(), Issuer: ca.Subject.String(),
		NotAfter: expires, CertPEM: certPEM, SigningCA: settings.CA, SigningCert: caPEM,
	}); err != nil {
		writeErr(w, http.StatusInternalServerError, "node certificate save failed")
		return
	}
	s.audit(r, "node.certificate.issue", map[string]any{"id": n.ID, "ca": settings.CA, "serial": serial.String()})
	writeJSON(w, http.StatusOK, freeradius.CertificateBundle{ServerPEM: certPEM, CAPEM: caPEM})
}
