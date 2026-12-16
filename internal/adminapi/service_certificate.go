package adminapi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"halocta/internal/store"
)

func servicePEM(raw string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for text := strings.TrimSpace(raw); text != ""; {
		if !strings.HasPrefix(text, "-----BEGIN CERTIFICATE-----") {
			return nil, errors.New("证书链只能包含 PEM 公开证书")
		}
		block, rest := pem.Decode([]byte(text))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || strings.Count(text, "-----BEGIN ") != strings.Count(string(rest), "-----BEGIN ")+1 {
			return nil, errors.New("无效的 PEM 证书链")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.New("无法读取证书")
		}
		out = append(out, cert)
		text = strings.TrimSpace(string(rest))
	}
	if len(out) == 0 {
		return nil, errors.New("请选择服务器证书和中间证书链")
	}
	return out, nil
}

// A public registration may document an expired or privately signed leaf.
// Key custody is separate and requires a valid, trusted server certificate.
func externalTrustPath(leaf *x509.Certificate, chain []*x509.Certificate, root string, now time.Time) ([]*x509.Certificate, error) {
	opts := x509.VerifyOptions{CurrentTime: now, Intermediates: x509.NewCertPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	last := leaf
	for _, issuer := range chain {
		if !bytes.Equal(last.RawIssuer, issuer.RawSubject) || last.CheckSignatureFrom(issuer) != nil {
			return nil, errors.New("证书链顺序有误，请从服务器证书开始依次提供签发它的中间证书")
		}
		opts.Intermediates.AddCert(issuer)
		last = issuer
	}
	if root != "" {
		roots, err := servicePEM(root)
		if err != nil || len(roots) != 1 || validateCurrentCA(roots[0], now) != nil ||
			!bytes.Equal(roots[0].RawIssuer, roots[0].RawSubject) || roots[0].CheckSignatureFrom(roots[0]) != nil {
			return nil, errors.New("请选择有效的自签企业根 CA 公开证书")
		}
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(roots[0])
	}
	paths, err := leaf.Verify(opts)
	if err != nil {
		var unknown x509.UnknownAuthorityError
		if errors.As(err, &unknown) {
			return nil, errors.New("证书链未连到受信任根。请补齐中间证书，使用企业 CA 时请提供公开根证书。")
		}
		return nil, err
	}
	if len(paths[0]) < 2 || !now.Before(leaf.NotAfter) {
		return nil, errors.New("需要当前有效且由 CA 签发的服务器证书")
	}
	return paths[0], nil
}

func protectedServiceKey(pass, leaf, key string) (string, error) {
	if pass == "" {
		return "", enrollmentFault{503, "请先配置 PKI 密钥保护口令"}
	}
	pair, err := tls.X509KeyPair([]byte(leaf), []byte(key))
	if err != nil {
		return "", invalid(errors.New("证书与私钥不匹配，请提供对应的未加密 PEM 私钥"))
	}
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		return "", invalid(errors.New("不支持的服务私钥格式"))
	}
	return encryptKey(pass, asPEM("PRIVATE KEY", der))
}

func (s *Server) importServiceCertificate(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
	if !certAdmin(r) {
		return enrollmentFault{403, "需要系统管理员权限"}
	}
	db, ok := s.Store.(httpsAssetStore)
	if !ok {
		return enrollmentFault{503, "HTTPS 证书库不可用"}
	}
	var in struct{ Mode, Host, Chain, Key, Root string }
	if err := decode(r, &in); err != nil {
		return invalid(err)
	}
	// Clients predating custody controls submitted a key only for transient verification.
	legacy := in.Mode == "" && in.Key != ""
	if in.Mode == "" {
		in.Mode = "register"
	}
	if in.Mode != "register" && in.Mode != "manage" {
		return invalid(errors.New("请选择公开登记或托管发布"))
	}
	if in.Mode == "register" && in.Key != "" && !legacy {
		return invalid(errors.New("公开登记只接受公开证书，请移除私钥"))
	}
	host := strings.ToLower(strings.TrimSpace(in.Host))
	if host == "" || len(host) > 253 || strings.ContainsAny(host, "/*?#@") {
		return invalid(errors.New("请输入实际访问服务使用的域名或 IP 地址"))
	}
	chain, err := servicePEM(in.Chain)
	if err != nil {
		return invalid(err)
	}
	leaf := chain[0]
	if leaf.IsCA || ((len(leaf.ExtKeyUsage) > 0 || len(leaf.UnknownExtKeyUsage) > 0) &&
		!slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny)) {
		return invalid(errors.New("证书用途不支持 HTTPS 服务器认证"))
	}
	if leaf.VerifyHostname(host) != nil {
		return invalid(errors.New("请选择覆盖该访问域名或 IP 的服务器证书"))
	}
	fp := fingerprint(leaf.Raw)
	pub := asPEM("CERTIFICATE", leaf.Raw)
	cert := store.HTTPSIssuedCertificate{ID: "ext-" + fp, Source: "external", Leaf: pub, Fingerprint: fp}
	blob := ""
	if in.Mode == "manage" || legacy {
		cert.Root = strings.TrimSpace(in.Root)
		path, err := externalTrustPath(leaf, chain[1:], cert.Root, time.Now())
		if err != nil {
			return invalid(err)
		}
		if cert.Root != "" {
			cert.Root = asPEM("CERTIFICATE", path[len(path)-1].Raw)
		}
		// The local delivery verifier needs the direct issuer even for a leaf
		// signed directly by a system root. Omit redundant trust roots otherwise.
		issuers := path[1:]
		if len(issuers) > 1 {
			issuers = issuers[:len(issuers)-1]
		}
		for _, issuer := range issuers {
			cert.Chain += asPEM("CERTIFICATE", issuer.Raw)
		}
		if in.Mode == "manage" {
			blob, err = protectedServiceKey(s.PKIPassphrase, pub, in.Key)
			if err != nil {
				return err
			}
		} else if _, err := tls.X509KeyPair([]byte(pub), []byte(in.Key)); err != nil {
			return invalid(errors.New("私钥无法读取或与服务器证书不匹配"))
		}
	} else if strings.TrimSpace(in.Root) != "" {
		// Reject non-public material even in optional fields.
		roots, err := servicePEM(in.Root)
		if err != nil || len(roots) != 1 || !roots[0].IsCA {
			return invalid(errors.New("请选择一张公开根 CA 证书"))
		}
	}
	record := store.CertRecord{Name: "HTTPS · " + host + " · " + fp[:16], Type: "https", Subject: leaf.Subject.String(), Issuer: leaf.Issuer.String(), NotAfter: leaf.NotAfter, CertPEM: pub}
	managed, err := db.RecordExternalHTTPSCertificate(r.Context(), record, cert, blob, currentUser(r))
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"host": host, "issuer": leaf.Issuer.String(), "expires": leaf.NotAfter, "fingerprint": fp, "assetId": cert.ID, "managed": managed})
	return nil
}
