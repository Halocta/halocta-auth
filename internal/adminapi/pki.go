package adminapi

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/scrypt"

	"halocta/internal/freeradius"
	"halocta/internal/store"
)

// PKI passphrase handling: CA private keys are the crown jewels of the
// internal PKI, so they are stored AES-256-GCM encrypted under a key
// derived (scrypt) from -pki-passphrase. Without a passphrase the key is
// stored in the clear — development only, and the API marks such CAs.

func encryptKey(passphrase, keyPEM string) (string, error) {
	if passphrase == "" {
		return keyPEM, nil
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	kek, err := scrypt.Key([]byte(passphrase), salt, 32768, 8, 1, 32)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(keyPEM), nil)
	out := make([]byte, 0, 4+16+len(nonce)+len(sealed))
	var sl [4]byte
	binary.BigEndian.PutUint32(sl[:], uint32(len(salt)))
	out = append(out, sl[:]...)
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return "ENC1:" + pemEncodeBytes(out), nil
}

func decryptKey(passphrase, blob string) (string, error) {
	if !strings.HasPrefix(blob, "ENC1:") {
		return blob, nil // stored in the clear
	}
	raw, _ := pemDecodeBytes(strings.TrimPrefix(blob, "ENC1:"))
	if len(raw) < 4+16+13 {
		return "", errors.New("pki: corrupted encrypted key")
	}
	saltLen := binary.BigEndian.Uint32(raw[:4])
	if saltLen != 16 || len(raw) < 4+int(saltLen)+12+16 {
		return "", errors.New("pki: corrupted encrypted key")
	}
	salt := raw[4 : 4+saltLen]
	kek, err := scrypt.Key([]byte(passphrase), salt, 32768, 8, 1, 32)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	body := raw[4+saltLen:]
	ns := gcm.NonceSize()
	if len(body) < ns {
		return "", errors.New("pki: corrupted encrypted key")
	}
	plain, err := gcm.Open(nil, body[:ns], body[ns:], nil)
	if err != nil {
		return "", errors.New("pki: wrong passphrase for CA key")
	}
	return string(plain), nil
}

func pemEncodeBytes(b []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "HALOCTA ENC", Bytes: b}))
}

func pemDecodeBytes(s string) ([]byte, bool) {
	block, _ := pem.Decode([]byte(s))
	if block == nil {
		return nil, false
	}
	return block.Bytes, true
}

// issueCert is the shared issuer for self-signed generation and CA
// signing. parent == nil means self-signed (the key signs itself); a CA
// parent signs the leaf.
func issueCert(cn string, days int, isCA bool, sans []string, parent *x509.Certificate, parentKey *rsa.PrivateKey) (certDER []byte, key *rsa.PrivateKey, cert *x509.Certificate, err error) {
	key, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Halocta Auth"}},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 0, days),
	}
	if isCA {
		tmpl.IsCA = true
		tmpl.MaxPathLen = 1
		tmpl.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature
		tmpl.BasicConstraintsValid = true
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
		for _, san := range sans {
			if ip := net.ParseIP(san); ip != nil {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
			} else if san != "" {
				tmpl.DNSNames = append(tmpl.DNSNames, san)
			}
		}
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent, parentKey
	}
	certDER, err = x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err = x509.ParseCertificate(certDER)
	if err != nil {
		return nil, nil, nil, err
	}
	return certDER, key, cert, nil
}

// loadCA fetches a stored CA (certificate + decrypted private key) for
// signing.
func (s *Server) loadCA(ctx context.Context, name string) (*x509.Certificate, *rsa.PrivateKey, error) {
	ca, blob, err := s.storedCA(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	key, err := s.caSigningKey(ca, blob)
	return ca, key, err
}

func (s *Server) storedCA(ctx context.Context, name string) (*x509.Certificate, string, error) {
	c := s.certStore()
	if c == nil {
		return nil, "", errors.New("certificate store not configured")
	}
	keyStore, ok := c.(interface {
		GetCertKey(ctx context.Context, name string) (string, string, error)
	})
	if !ok {
		return nil, "", errors.New("certificate key store not configured")
	}
	certPEM, keyBlob, err := keyStore.GetCertKey(ctx, name)
	if err != nil {
		return nil, "", fmt.Errorf("CA %q not found", name)
	}
	caCert, err := freeradius.ParseCertificate([]byte(certPEM))
	if err != nil {
		return nil, "", err
	}
	if !caCert.IsCA {
		return nil, "", fmt.Errorf("certificate %q is not a CA", name)
	}
	return caCert, keyBlob, nil
}

func (s *Server) caSigningKey(ca *x509.Certificate, keyBlob string) (*rsa.PrivateKey, error) {
	keyPEM, err := decryptKey(s.PKIPassphrase, keyBlob)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode([]byte(keyPEM))
	if kb == nil {
		return nil, errors.New("pki: CA key is not PEM (passphrase mismatch?)")
	}
	caKey, err := x509.ParsePKCS1PrivateKey(kb.Bytes)
	if err != nil {
		return nil, err
	}
	if !caKey.PublicKey.Equal(ca.PublicKey) {
		return nil, errors.New("pki: CA certificate and key do not match")
	}
	return caKey, nil
}

var _ = store.CertRecord{} // keep import when handlers move

// handleCertSign issues a certificate signed by a stored CA.
//
//	POST /v1/certificates/sign {ca, name, type, cn, hosts[], days, deploy}
//
// The CA's private key stays on the server; the leaf key is returned
// exactly once (and optionally deployed to the service directory).
func (s *Server) handleCertSign(w http.ResponseWriter, r *http.Request) {
	c := s.certStore()
	if c == nil {
		writeErr(w, http.StatusNotImplemented, "certificate store not configured")
		return
	}
	var req struct {
		CA     string   `json:"ca"`
		Name   string   `json:"name"`
		Type   string   `json:"type"`
		CN     string   `json:"cn"`
		Hosts  []string `json:"hosts"` // SANs: DNS names or IPs
		Days   int      `json:"days"`
		Deploy bool     `json:"deploy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.CA == "" || req.Name == "" || req.CN == "" {
		writeErr(w, http.StatusBadRequest, "ca, name and cn are required")
		return
	}
	if req.Type == "" {
		req.Type = "eap"
	}
	if req.Days <= 0 || req.Days > 3650 {
		req.Days = 825
	}
	caCert, caKey, err := s.loadCA(r.Context(), req.CA)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A leaf must not outlive its CA.
	maxDays := int(time.Until(caCert.NotAfter).Hours() / 24)
	if req.Days > maxDays {
		req.Days = maxDays
	}
	der, key, leaf, err := issueCert(req.CN, req.Days, false, req.Hosts, caCert, caKey)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "signing failed: "+err.Error())
		return
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err := c.UpsertCert(r.Context(), store.CertRecord{
		Name: req.Name, Type: req.Type, CertPEM: certPEM,
		Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(), NotAfter: leaf.NotAfter, SigningCA: req.CA, SigningCert: asPEM("CERTIFICATE", caCert.Raw),
	}); err != nil {
		mapStoreErr(w, err, "certificate")
		return
	}
	deployed := ""
	if req.Deploy && s.CertOutDir != "" {
		if err := deployCert(s.CertOutDir, s.ReloadCmd, req.Name, certPEM, keyPEM); err != nil {
			writeErr(w, http.StatusInternalServerError, "certificate stored but deploy failed: "+err.Error())
			return
		}
		deployed = s.CertOutDir
	}
	s.audit(r, "certificate.sign", map[string]any{"ca": req.CA, "name": req.Name, "cn": req.CN, "deployed": deployed})
	writeJSON(w, http.StatusOK, map[string]any{
		"name": req.Name, "ca": req.CA, "cert_pem": certPEM, "key_pem": keyPEM,
		"not_after": leaf.NotAfter.Format("2006-01-02"), "deployed_to": deployed,
	})
}
