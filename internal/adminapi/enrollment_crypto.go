package adminapi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"halocta/internal/store"
)

var enrollmentEKU = map[string]x509.ExtKeyUsage{"serverAuth": x509.ExtKeyUsageServerAuth, "clientAuth": x509.ExtKeyUsageClientAuth, "codeSigning": x509.ExtKeyUsageCodeSigning, "emailProtection": x509.ExtKeyUsageEmailProtection}
var enrollmentSignatures = map[string]x509.SignatureAlgorithm{"RSA / SHA-256": x509.SHA256WithRSA, "RSA / SHA-384": x509.SHA384WithRSA, "RSA-PSS / SHA-256": x509.SHA256WithRSAPSS, "RSA-PSS / SHA-384": x509.SHA384WithRSAPSS}
var enrollmentKeys = []string{"RSA 2048", "RSA 3072", "RSA 4096", "ECDSA P-256", "ECDSA P-384"}
var mappings = strings.Fields("web-dns web-dns-ip node-dns node-fqdn gateway-dns gateway-dns-ip user-id user-upn user-email asset-uri asset-dns service-dns service-dns-uri workload-uri workload-dns publisher-id")

var dottedIPv4 = regexp.MustCompile(`^\d+\.\d+\.\d+\.\d+$`)

func isDNS(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") || dottedIPv4.MatchString(s) {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}
func validateProfile(p store.EnrollmentProfile) error {
	for _, value := range []string{p.Organization, p.OrgUnit} {
		if utf8.RuneCountInString(value) > 64 || value != strings.TrimSpace(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
			return errors.New("组织和部门名称最多 64 个字符，不可包含控制字符或首尾空格")
		}
	}
	if strings.TrimSpace(p.Name) == "" || len(p.Name) > 160 || p.Issuer == "" || p.Revision < 0 || p.Days < 1 || p.Days > 3650 || p.Renew < 0 || p.Renew >= p.Days {
		return errors.New("invalid template name, issuer or lifetime")
	}
	if !slices.Contains(mappings, p.Identity) || !slices.Contains([]string{"managed", "csr", "choice"}, p.Enrollment) || !slices.Contains(p.AllowedKeys, p.Key) || len(p.Functions) == 0 || enrollmentSignatures[p.Signature] == 0 {
		return errors.New("invalid enrollment method, identity, functions or signing algorithm")
	}
	if p.AutoRenew && (p.Scenario != "https" || p.Renew < 1 || len(p.Functions) != 1 || p.Functions[0] != "serverAuth") {
		return errors.New("automatic renewal requires an HTTPS server-only template and a positive renewal window")
	}
	for _, k := range p.AllowedKeys {
		if !slices.Contains(enrollmentKeys, k) {
			return errors.New("unsupported public key")
		}
	}
	for _, f := range p.Functions {
		if _, ok := enrollmentEKU[f]; !ok {
			return errors.New("unsupported extended key usage")
		}
	}
	return nil
}
func keyLabel(key any) string {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	}
	return ""
}
func newSubjectKey(label string) (crypto.Signer, error) {
	switch label {
	case "RSA 2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "RSA 3072":
		return rsa.GenerateKey(rand.Reader, 3072)
	case "RSA 4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ECDSA P-256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ECDSA P-384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	}
	return nil, errors.New("unsupported key")
}
func asPEM(kind string, b []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b}))
}
func fingerprint(b []byte) string {
	v := sha256.Sum256(b)
	return strings.ToUpper(hex.EncodeToString(v[:]))
}
func parsePublicCertificate(s string) (*x509.Certificate, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, errors.New("missing certificate")
	}
	return x509.ParseCertificate(b.Bytes)
}
func currentCA(c *x509.Certificate) bool {
	return validateCurrentCA(c, time.Now()) == nil
}

func validateCurrentCA(c *x509.Certificate, now time.Time) error {
	switch {
	case !c.BasicConstraintsValid:
		return fmt.Errorf("证书 %q 缺少 CA 基本约束（Basic Constraints）", c.Subject.String())
	case !c.IsCA:
		return fmt.Errorf("证书 %q 的基本约束是 CA=FALSE，请选择已颁发的从属 CA 证书", c.Subject.String())
	case c.KeyUsage&x509.KeyUsageCertSign == 0:
		return fmt.Errorf("证书 %q 的密钥用法缺少证书签名（Certificate Sign）", c.Subject.String())
	case now.Before(c.NotBefore):
		return fmt.Errorf("证书 %q 尚未生效：生效时间 %s，管理节点时间 %s", c.Subject.String(), c.NotBefore.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	case !now.Before(c.NotAfter):
		return fmt.Errorf("证书 %q 已过期：到期时间 %s，管理节点时间 %s", c.Subject.String(), c.NotAfter.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	default:
		return nil
	}
}

type enrollmentInput struct {
	HoldKey       bool     `json:"holdKey,omitempty"`
	CommonName    string   `json:"commonName,omitempty"`
	Delivery      string   `json:"delivery,omitempty"`
	OriginService string   `json:"originService,omitempty"`
	Method        string   `json:"method,omitempty"`
	Submission    string   `json:"submission,omitempty"`
	Template      string   `json:"template"`
	Owner         string   `json:"owner"`
	Subject       string   `json:"subject"`
	DNS           []string `json:"dns"`
	IP            string   `json:"ip"`
	IPs           []string `json:"ipAddresses,omitempty"`
	URI           string   `json:"uri"`
	Note          string   `json:"note"`
	Key           string   `json:"key"`
	CSR           string   `json:"csr"`
}

var sanOID = asn1.ObjectIdentifier{2, 5, 29, 17}
var upnOID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}

type otherName struct {
	OID   asn1.ObjectIdentifier
	Value asn1.RawValue
}

func upnSAN(value string) (asn1.RawValue, error) {
	valueDER, err := asn1.MarshalWithParams(value, "utf8")
	if err != nil {
		return asn1.RawValue{}, err
	}
	b, err := asn1.MarshalWithParams(otherName{upnOID, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: valueDER}}, "tag:0")
	return asn1.RawValue{FullBytes: b}, err
}

type enrollmentNames struct {
	subject string
	values  []asn1.RawValue
	labels  []string
}

func (n *enrollmentNames) add(tag int, label, value string, raw []byte) {
	n.values = append(n.values, asn1.RawValue{Class: 2, Tag: tag, Bytes: raw})
	n.labels = append(n.labels, label+":"+value)
}
func buildNames(p store.EnrollmentProfile, in enrollmentInput) (enrollmentNames, error) {
	n := enrollmentNames{subject: strings.TrimSpace(in.Subject), labels: []string{}}
	if strings.HasPrefix(p.Identity, "user-") {
		n.subject = in.Owner
	}
	addresses := in.IPs
	if in.IP != "" {
		if len(addresses) > 0 {
			return n, errors.New("send only one IP address field")
		}
		addresses = []string{in.IP}
	}
	dnsIdentity := strings.Contains(p.Identity, "dns") || strings.HasSuffix(p.Identity, "fqdn")
	acceptsIP := p.Identity == "web-dns" || p.Identity == "web-dns-ip" || p.Identity == "gateway-dns" || p.Identity == "gateway-dns-ip"
	if dnsIdentity {
		switch {
		case in.CommonName != "":
			if !slices.Contains(in.DNS, in.CommonName) && !slices.Contains(addresses, in.CommonName) {
				return n, errors.New("主要名称 CN 必须包含在本次申请的 DNS 或 IP SAN 中")
			}
			n.subject = in.CommonName
		case len(in.DNS) > 0:
			n.subject = in.DNS[0]
		case acceptsIP && len(addresses) > 0:
			n.subject = addresses[0]
		default:
			return n, errors.New("请在申请中填写主要域名或 IP 地址")
		}
	}
	if n.subject == "" || len(n.subject) > 253 || strings.ContainsAny(n.subject, "\r\n\x00") {
		return n, errors.New("invalid certificate subject")
	}
	dnsSeen := make(map[string]bool)
	for _, v := range in.DNS {
		// A legacy non-DNS identity could explicitly register a SAN. Keep
		// historically approved requests eligible for review and renewal.
		if !dnsIdentity && !slices.Contains(p.Functions, "serverAuth") && !slices.Contains(p.DNS, v) {
			return n, errors.New("此身份映射不支持 DNS SAN")
		}
		key := strings.ToLower(v)
		if !isDNS(key) || dnsSeen[key] {
			return n, errors.New("请输入有效且不重复的完整域名")
		}
		dnsSeen[key] = true
		n.add(2, "DNS", v, []byte(v))
	}
	seen := make(map[string]bool)
	for _, address := range addresses {
		ip := net.ParseIP(address)
		if !acceptsIP || ip == nil {
			return n, errors.New("invalid IP for this template")
		}
		if seen[ip.String()] {
			return n, errors.New("duplicate IP address")
		}
		seen[ip.String()] = true
		if v := ip.To4(); v != nil {
			ip = v
		}
		n.add(7, "IP", ip.String(), ip)
	}
	if in.URI != "" && !strings.HasSuffix(p.Identity, "-uri") {
		return n, errors.New("URI outside template")
	}
	var uri string
	switch p.Identity {
	case "user-email", "user-upn":
		a, e := mail.ParseAddress(in.Owner)
		if e != nil || a.Address != in.Owner {
			return n, errors.New("this identity mapping requires an account with a verified email address or UPN")
		}
		if p.Identity == "user-email" {
			n.add(1, "email", in.Owner, []byte(in.Owner))
		} else {
			v, e := upnSAN(in.Owner)
			if e != nil {
				return n, e
			}
			n.values = append(n.values, v)
			n.labels = append(n.labels, "UPN:"+in.Owner)
		}
	case "user-id":
		uri = "urn:halocta:user:" + url.PathEscape(in.Owner)
	case "asset-uri":
		uri = "urn:halocta:asset:" + url.PathEscape(n.subject)
	case "service-dns-uri", "workload-uri":
		u, e := url.ParseRequestURI(in.URI)
		if e != nil || u.Scheme == "" || !utf8.ValidString(in.URI) {
			return n, errors.New("enter an absolute service URI")
		}
		uri = in.URI
	}
	if uri != "" {
		n.add(6, "URI", uri, []byte(uri))
	}
	return n, nil
}
func (n enrollmentNames) distinguishedName(p store.EnrollmentProfile) pkix.Name {
	dn := pkix.Name{CommonName: n.subject}
	if p.Organization != "" {
		dn.Organization = []string{p.Organization}
	}
	if p.OrgUnit != "" {
		dn.OrganizationalUnit = []string{p.OrgUnit}
	}
	return dn
}

func (n enrollmentNames) extensions() ([]pkix.Extension, error) {
	if len(n.values) == 0 {
		return nil, nil
	}
	b, e := asn1.Marshal(n.values)
	return []pkix.Extension{{Id: sanOID, Value: b}}, e
}
func parseEnrollmentCSR(s string, p store.EnrollmentProfile, n enrollmentNames) (*x509.CertificateRequest, error) {
	b, rest := pem.Decode([]byte(strings.TrimSpace(s)))
	if b == nil || b.Type != "CERTIFICATE REQUEST" || len(strings.TrimSpace(string(rest))) != 0 {
		return nil, errors.New("upload one PEM certificate request")
	}
	csr, e := x509.ParseCertificateRequest(b.Bytes)
	if e != nil || csr.CheckSignature() != nil {
		return nil, errors.New("invalid CSR signature")
	}
	if !strings.HasPrefix(strings.TrimSpace(s), "-----BEGIN CERTIFICATE REQUEST-----") {
		return nil, errors.New("expected a PEM CSR only")
	}
	if !slices.Contains(p.AllowedKeys, keyLabel(csr.PublicKey)) {
		return nil, errors.New("CSR key is outside the template")
	}
	if csr.Subject.CommonName != "" && csr.Subject.CommonName != n.subject {
		return nil, errors.New("CSR common name differs from the approved subject")
	}
	// SANs are optional in a CSR. Rebuild the leaf exclusively from the approved names.
	allowed := map[string]bool{}
	for _, v := range n.values {
		b, _ := asn1.Marshal(v)
		allowed[string(b)] = true
	}
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(sanOID) {
			continue
		}
		var names []asn1.RawValue
		rest, e := asn1.Unmarshal(ext.Value, &names)
		if e != nil || len(rest) != 0 {
			return nil, errors.New("malformed CSR SAN")
		}
		for _, name := range names {
			if !allowed[string(name.FullBytes)] {
				return nil, errors.New("CSR contains a SAN outside the approved request")
			}
		}
	}
	return csr, nil
}
func issueEnrollment(p store.EnrollmentProfile, n enrollmentNames, csr *x509.CertificateRequest, ca *x509.Certificate, key crypto.Signer) (*x509.Certificate, error) {
	now := time.Now().UTC()
	expires := now.AddDate(0, 0, p.Days)
	if expires.After(ca.NotAfter) {
		expires = ca.NotAfter
	}
	serial, e := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
	if e != nil {
		return nil, e
	}
	exts, e := n.extensions()
	if e != nil {
		return nil, e
	}
	x := &x509.Certificate{SerialNumber: serial, Subject: n.distinguishedName(p), NotBefore: now, NotAfter: expires, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtraExtensions: exts, SignatureAlgorithm: enrollmentSignatures[p.Signature]}
	for _, f := range p.Functions {
		x.ExtKeyUsage = append(x.ExtKeyUsage, enrollmentEKU[f])
	}
	if _, ok := csr.PublicKey.(*rsa.PublicKey); ok && slices.Contains(p.Functions, "serverAuth") {
		x.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	der, e := x509.CreateCertificate(rand.Reader, x, ca, csr.PublicKey, key)
	if e != nil {
		return nil, e
	}
	return x509.ParseCertificate(der)
}
