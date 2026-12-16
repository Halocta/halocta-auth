package adminapi

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"halocta/internal/store"
)

//go:embed assets/offline-ca.sh
var offlineCATool string

func publicCA(p string) (*x509.Certificate, error) {
	text := strings.TrimSpace(p)
	b, rest := pem.Decode([]byte(text))
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || !strings.HasPrefix(text, "-----BEGIN CERTIFICATE-----") || strings.Count(text, "-----BEGIN ") != 1 {
		return nil, errors.New("请上传单张 PEM 格式的公开 CA 证书")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("无法解析 X.509 证书：%w", err)
	}
	if err = validateCurrentCA(c, time.Now()); err != nil {
		return nil, err
	}
	return c, nil
}
func offlineRoot(raw string) (*x509.Certificate, error) {
	c, err := publicCA(raw)
	if err != nil {
		return nil, fmt.Errorf("根证书：%w", err)
	}
	if c.Subject.CommonName == "" || !bytes.Equal(c.RawIssuer, c.RawSubject) || c.CheckSignatureFrom(c) != nil || c.MaxPathLenZero || len(c.UnhandledCriticalExtensions) > 0 {
		return nil, errors.New("需要可以签署中间 CA 的自签根证书")
	}
	return c, nil
}
func validateIntermediate(r store.IntermediateRequest, leaf *x509.Certificate) (*x509.Certificate, error) {
	root, err := offlineRoot(r.Root)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode([]byte(r.CSR))
	if b == nil {
		return nil, errors.New("申请中的 CSR 无效")
	}
	csr, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil || csr.CheckSignature() != nil || !bytes.Equal(csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) || !bytes.Equal(csr.RawSubject, leaf.RawSubject) {
		return nil, errors.New("签回证书的名称或公钥与原 CSR 不符")
	}
	switch {
	case !leaf.MaxPathLenZero:
		return nil, errors.New("签回的中间 CA 未明确限制路径长度为 0。请检查从属 CA 模板的基本约束（Path Length Constraint）。")
	case leaf.NotAfter.After(root.NotAfter) || leaf.NotBefore.Before(root.NotBefore):
		return nil, fmt.Errorf("中间 CA 的有效期 %s 至 %s 超出登记根的有效期 %s 至 %s", leaf.NotBefore.Format(time.RFC3339), leaf.NotAfter.Format(time.RFC3339), root.NotBefore.Format(time.RFC3339), root.NotAfter.Format(time.RFC3339))
	case !bytes.Equal(root.RawSubject, leaf.RawIssuer):
		return nil, fmt.Errorf("中间 CA 的签发者 %q 与登记的根 %q 不匹配", leaf.Issuer.String(), root.Subject.String())
	case bytes.Equal(root.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo):
		return nil, errors.New("中间 CA 与根证书使用了相同公钥，请选择签回的中间 CA 证书")
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil || leaf.CheckSignatureFrom(root) != nil {
		return nil, errors.New("签回证书未通过登记根证书的链验证")
	}
	return root, nil
}
func authorityRecord(name string, c *x509.Certificate) store.CertRecord {
	return store.CertRecord{Name: name, Type: "ca", Subject: c.Subject.String(), Issuer: c.Issuer.String(), CertPEM: asPEM("CERTIFICATE", c.Raw), NotAfter: c.NotAfter}
}
func (s *Server) createIntermediate(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
	var in struct{ Name, Root string }
	if err := decode(r, &in); err != nil {
		return invalid(err)
	}
	if s.PKIPassphrase == "" {
		return enrollmentFault{503, "请先配置管理端 PKI 密钥加密口令"}
	}
	root, err := offlineRoot(in.Root)
	if err != nil {
		return invalid(err)
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 160 || name == root.Subject.CommonName || strings.ContainsAny(name, "\x00\r\n") {
		return enrollmentFault{400, "请使用独立的中间 CA 名称"}
	}
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: name}}, key)
	if err != nil {
		return err
	}
	blob, err := encryptKey(s.PKIPassphrase, asPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)))
	if err != nil {
		return err
	}
	rec := store.IntermediateRequest{Name: name, Root: asPEM("CERTIFICATE", root.Raw), CSR: asPEM("CERTIFICATE REQUEST", der)}
	if err = db.CreateIntermediateCA(r.Context(), &rec, root.Subject.CommonName, blob); err != nil {
		if errors.Is(err, store.ErrEnrollmentConflict) {
			return enrollmentFault{409, "中间 CA 名称已有证书或待签申请，或同名根与现有机构不符"}
		}
		return err
	}
	s.audit(r, "certificate.intermediate.request", map[string]any{"id": rec.ID, "name": name, "root": fingerprint(root.Raw)})
	writeJSON(w, 201, intermediateView(rec))
	return nil
}
func intermediateView(rec store.IntermediateRequest) map[string]string {
	root, _ := pem.Decode([]byte(rec.Root))
	csr, _ := pem.Decode([]byte(rec.CSR))
	v := map[string]string{"id": rec.ID, "name": rec.Name, "csr": rec.CSR}
	if root != nil {
		v["rootFingerprint"] = fingerprint(root.Bytes)
	}
	if csr != nil {
		v["csrFingerprint"] = fingerprint(csr.Bytes)
	}
	return v
}
func (s *Server) pendingIntermediate(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
	if !certAdmin(r) {
		return enrollmentFault{403, "需要系统管理员权限"}
	}
	list, err := db.PendingIntermediateCAs(r.Context())
	if err != nil {
		return err
	}
	out := make([]map[string]string, 0, len(list))
	for _, v := range list {
		out = append(out, intermediateView(v))
	}
	writeJSON(w, 200, out)
	return nil
}
func (s *Server) activateIntermediate(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
	var in struct{ Certificate string }
	if err := decode(r, &in); err != nil {
		return invalid(err)
	}
	intermediate, err := publicCA(in.Certificate)
	if err != nil {
		return invalid(fmt.Errorf("签回的中间 CA 证书：%w", err))
	}
	result := asPEM("CERTIFICATE", intermediate.Raw)
	err = db.ActivateIntermediateCA(r.Context(), r.PathValue("id"), result, func(rec store.IntermediateRequest, blob string) (a, b store.CertRecord, err error) {
		root, e := validateIntermediate(rec, intermediate)
		if e != nil {
			return a, b, invalid(e)
		}
		if _, e = s.caSigningKey(intermediate, blob); e != nil {
			return a, b, enrollmentFault{409, "原签发密钥不可用"}
		}
		return authorityRecord(root.Subject.CommonName, root), authorityRecord(rec.Name, intermediate), nil
	})
	if err != nil {
		return err
	}
	s.audit(r, "certificate.intermediate.activate", map[string]any{"id": r.PathValue("id"), "fingerprint": fingerprint(intermediate.Raw)})
	writeJSON(w, 200, map[string]string{"name": intermediate.Subject.CommonName})
	return nil
}
