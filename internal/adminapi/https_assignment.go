package adminapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"halocta/internal/store"
)

type httpsAssignmentStore interface {
	HTTPSCertificateChoices(context.Context, string) (store.HTTPSBinding, []store.HTTPSIssuedCertificate, error)
	AssignHTTPSCertificate(context.Context, string, string, string, int64, func(store.HTTPSBinding, store.HTTPSIssuedCertificate, string) (string, error)) (int64, error)
}

type httpsAssetStore interface {
	RecordExternalHTTPSCertificate(context.Context, store.CertRecord, store.HTTPSIssuedCertificate, string, string) (bool, error)
	HTTPSCertificateAssets(context.Context) (map[string]store.HTTPSAssetMetadata, error)
}

type httpsChoice struct {
	AssetID     string    `json:"assetId"`
	Source      string    `json:"source"`
	RequestID   string    `json:"requestId,omitempty"`
	Name        string    `json:"name"`
	Issuer      string    `json:"issuer"`
	Expires     time.Time `json:"expires"`
	Fingerprint string    `json:"fingerprint"`
	NeedsKey    bool      `json:"needsKey"`
}

func eligibleHTTPSCertificate(rec store.HTTPSIssuedCertificate, names []string, lists *inventoryCRLs) (*x509.Certificate, error) {
	leaves, err := servicePEM(rec.Leaf)
	if err != nil || len(leaves) != 1 {
		return nil, errors.New("无法解析已签发的 HTTPS 服务器证书")
	}
	leaf := leaves[0]
	if leaf.IsCA || fingerprint(leaf.Raw) != rec.Fingerprint {
		return nil, errors.New("服务器证书指纹不匹配或类型错误")
	}
	var issuers []*x509.Certificate
	if rec.Source == "external" {
		if rec.Chain != "" {
			issuers, err = servicePEM(rec.Chain)
			if err != nil {
				return nil, err
			}
		}
		path, err := externalTrustPath(leaf, issuers, rec.Root, lists.now)
		if err != nil {
			return nil, err
		}
		issuers = path[1:]
	} else {
		// Internal templates require an explicit serverAuth usage and pin the
		// issuing CA, including privately operated intermediate authorities.
		if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
			return nil, errors.New("证书用途不包含服务器认证")
		}
		issuers, err = servicePEM(rec.Chain)
		if err != nil || len(issuers) != 1 || fingerprint(issuers[0].Raw) != rec.IssuerDigest || validateCurrentCA(issuers[0], lists.now) != nil {
			return nil, errors.New("签发时的 CA 链不完整或已失效")
		}
		roots := x509.NewCertPool()
		roots.AddCert(issuers[0])
		if _, err = leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: lists.now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil || !lists.now.Before(leaf.NotAfter) {
			return nil, errors.New("服务器证书已失效或未通过签发链验证")
		}
	}
	if lists.dir != "" && lists.lookup(leaf, issuers).State != "unlisted" {
		return nil, errors.New("证书未通过签发机构的吊销清单核验")
	}
	if len(names) == 0 {
		return nil, errors.New("该服务尚未登记 HTTPS 入口")
	}
	for _, name := range names {
		if name == "" || leaf.VerifyHostname(name) != nil {
			return nil, errors.New("证书名称没有覆盖该服务的全部入口")
		}
	}
	return leaf, nil
}

func (s *Server) httpsCertificateChoices(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
	if !certAdmin(r) {
		return enrollmentFault{403, "需要管理员权限来配置服务证书"}
	}
	db, ok := s.Store.(httpsAssignmentStore)
	if !ok {
		return enrollmentFault{503, "HTTPS 服务存储不可用"}
	}
	service := r.URL.Query().Get("service")
	if service == "" {
		return invalid(errors.New("请选择服务"))
	}
	state, records, err := db.HTTPSCertificateChoices(r.Context(), service)
	if err != nil {
		return err
	}
	out := struct {
		store.HTTPSBinding
		CurrentAssetID string        `json:"currentAssetId"`
		Certificates   []httpsChoice `json:"certificates"`
	}{state, state.CurrentCertificateID, []httpsChoice{}}
	lists := newInventoryCRLs(s.InventoryCRLDir)
	for _, rec := range records {
		leaf, err := eligibleHTTPSCertificate(rec, state.Names, lists)
		if err != nil {
			continue
		}
		name := leaf.Subject.CommonName
		if name == "" {
			name = state.Names[0]
		}
		out.Certificates = append(out.Certificates, httpsChoice{AssetID: rec.ID, Source: rec.Source, RequestID: rec.RequestID, Name: name, Issuer: leaf.Issuer.CommonName, Expires: leaf.NotAfter, Fingerprint: rec.Fingerprint, NeedsKey: !rec.HasKey})
	}
	writeJSON(w, 200, out)
	return nil
}

func (s *Server) assignHTTPSCertificate(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
	if !certAdmin(r) {
		return enrollmentFault{403, "需要管理员权限来配置服务证书"}
	}
	db, ok := s.Store.(httpsAssignmentStore)
	if !ok {
		return enrollmentFault{503, "HTTPS 服务存储不可用"}
	}
	var in struct {
		Service, AssetID, RequestID, ExpectedFingerprint, Key string
		ExpectedGeneration                                    *int64
	}
	if err := decode(r, &in); err != nil {
		return invalid(err)
	}
	id := in.AssetID
	if id != "" {
		if in.RequestID != "" || len(in.ExpectedFingerprint) != 64 {
			return invalid(errors.New("请确认本次选定的证书版本和指纹"))
		}
	} else {
		// Earlier console releases selected a specific issuance by its request ID.
		id = in.RequestID
	}
	if in.Service == "" || id == "" || in.ExpectedGeneration == nil || *in.ExpectedGeneration < 0 {
		return invalid(errors.New("请选择服务和已签发证书，并提供当前目标版本"))
	}
	if s.PKIPassphrase == "" {
		return enrollmentFault{503, "请先配置 PKI 密钥保护口令"}
	}
	var selected store.HTTPSIssuedCertificate
	generation, err := db.AssignHTTPSCertificate(r.Context(), in.Service, id, currentUser(r), *in.ExpectedGeneration,
		func(state store.HTTPSBinding, rec store.HTTPSIssuedCertificate, stored string) (string, error) {
			selected = rec
			if (in.AssetID != "" && (in.AssetID != rec.ID || !strings.EqualFold(in.ExpectedFingerprint, rec.Fingerprint))) ||
				(in.RequestID != "" && in.RequestID != rec.RequestID) {
				return "", store.ErrEnrollmentConflict
			}
			if rec.Source == "external" && stored == "" {
				return "", invalid(errors.New("请先在证书管理中明确托管这张外部证书"))
			}
			if _, err := eligibleHTTPSCertificate(rec, state.Names, newInventoryCRLs(s.InventoryCRLDir)); err != nil {
				return "", invalid(err)
			}
			key := in.Key
			if stored != "" {
				if key != "" {
					if state.CurrentCertificateID != rec.ID {
						return "", invalid(errors.New("该证书已有托管私钥"))
					}
					// A retried manual-key assignment can now have an active
					// service key. Accept only the original matching pair.
					if _, err := tls.X509KeyPair([]byte(rec.Leaf), []byte(key)); err != nil {
						return "", invalid(errors.New("证书与私钥不匹配"))
					}
				}
				if !strings.HasPrefix(stored, "ENC1:") {
					return "", enrollmentFault{503, "无法读取受保护的服务私钥"}
				}
				var err error
				key, err = decryptKey(s.PKIPassphrase, stored)
				if err != nil {
					return "", enrollmentFault{503, "无法解密托管私钥，请核对节点 PKI 配置"}
				}
				if _, err := tls.X509KeyPair([]byte(rec.Leaf), []byte(key)); err != nil {
					return "", enrollmentFault{503, "托管私钥与证书不匹配"}
				}
				return stored, nil
			}
			return protectedServiceKey(s.PKIPassphrase, rec.Leaf, key)
		})
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"service": in.Service, "requestId": selected.RequestID, "assetId": selected.ID, "generation": generation})
	return nil
}
