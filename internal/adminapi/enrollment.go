package adminapi

import (
	"context"
	"crypto/rand"
	"crypto/x509"

	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"halocta/internal/store"
)

type enrollmentStore interface {
	PendingIntermediateCAs(context.Context) ([]store.IntermediateRequest, error)
	CreateIntermediateCA(context.Context, *store.IntermediateRequest, string, string) error
	CancelIntermediateCA(context.Context, string) error
	ActivateIntermediateCA(context.Context, string, string, func(store.IntermediateRequest, string) (store.CertRecord, store.CertRecord, error)) error
	EnrollmentProfiles(context.Context) ([]store.EnrollmentProfile, error)
	EnrollmentProfile(context.Context, string) (store.EnrollmentProfile, error)
	SaveEnrollmentProfile(context.Context, store.EnrollmentProfile) error
	PrepareEnrollment(context.Context, string, string, string, store.EnrollmentProfile, string, string) error
	SubmitEnrollment(context.Context, *store.EnrollmentRecord, string) error
	Enrollment(context.Context, string) (store.EnrollmentRecord, error)
	Enrollments(context.Context, string, bool) ([]store.EnrollmentRecord, error)
	DecideEnrollment(context.Context, string, func(*store.EnrollmentRecord, store.EnrollmentProfile, string, string) error) error
	InsertAuthority(context.Context, store.CertRecord) error
}
type enrollmentHandler func(http.ResponseWriter, *http.Request, enrollmentStore) error
type enrollmentFault struct {
	code int
	msg  string
}

func (e enrollmentFault) Error() string { return e.msg }
func invalid(e error) error             { return enrollmentFault{400, e.Error()} }
func certAdmin(r *http.Request) bool {
	role, _ := r.Context().Value(roleKey).(string)
	return isSuper(role)
}
func (s *Server) registerEnrollment() {
	route := func(pattern string, h enrollmentHandler) {
		s.mux.HandleFunc(pattern, s.auth(func(w http.ResponseWriter, r *http.Request) {
			db, ok := s.Store.(enrollmentStore)
			if !ok {
				writeErr(w, 503, "enrollment storage unavailable")
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
			w.Header().Set("Cache-Control", "no-store")
			if e := h(w, r, db); e != nil {
				var f enrollmentFault
				switch {
				case errors.As(e, &f):
					writeErr(w, f.code, f.msg)
				case errors.Is(e, pgx.ErrNoRows), errors.Is(e, store.ErrNotFound):
					writeErr(w, 404, "record not found")
				case errors.Is(e, store.ErrEnrollmentConflict):
					writeErr(w, 409, e.Error())
				default:
					s.Log.Error("certificate enrollment", "err", e)
					writeErr(w, 500, "certificate operation failed")
				}
			}
		}))
	}
	route("POST /v1/certificate-services/https", s.importServiceCertificate)
	route("GET /v1/certificate-services/choices", s.httpsCertificateChoices)
	route("POST /v1/certificate-services/assignment", s.assignHTTPSCertificate)
	route("GET /v1/certificate-templates", func(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
		v, e := db.EnrollmentProfiles(r.Context())
		if e == nil {
			writeJSON(w, 200, v)
		}
		return e
	})
	route("POST /v1/certificate-templates", func(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
		if !certAdmin(r) {
			return enrollmentFault{403, "administrator approval required to manage certificate templates"}
		}
		var p store.EnrollmentProfile
		if e := decode(r, &p); e != nil {
			return invalid(e)
		}
		// Older clients can still send these fields. Addresses belong to
		// the individual request and are reviewed with its CSR.
		p.DNS, p.IPs = nil, nil
		if e := validateProfile(p); e != nil {
			return invalid(e)
		}
		ca, _, e := s.loadCA(r.Context(), p.Issuer)
		if e != nil || !currentCA(ca) {
			return enrollmentFault{400, "issuer has no usable CA signing key"}
		}
		if e := db.SaveEnrollmentProfile(r.Context(), p); e != nil {
			return e
		}
		s.audit(r, "certificate.template.save", map[string]any{"template": p.Name, "revision": p.Revision + 1})
		writeJSON(w, 200, map[string]int{"revision": p.Revision + 1})
		return nil
	})
	route("GET /v1/certificate-services/targets", func(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
		if !certAdmin(r) {
			return enrollmentFault{403, "administrator required"}
		}
		db, ok := s.Store.(interface {
			HTTPSMembers(context.Context) ([]store.HTTPSMember, error)
		})
		if !ok {
			return enrollmentFault{503, "HTTPS delivery unavailable"}
		}
		members, err := db.HTTPSMembers(r.Context())
		if err != nil {
			return err
		}
		writeJSON(w, 200, members)
		return nil
	})
	route("GET /v1/certificate-inventory", s.legacyInventory)
	route("GET /v1/certificate-authorities/intermediates", s.pendingIntermediate)
	route("POST /v1/certificate-authorities/intermediates", s.createIntermediate)
	route("POST /v1/certificate-authorities/intermediates/{id}/activate", s.activateIntermediate)
	route("POST /v1/certificate-authorities/intermediates/{id}/cancel", func(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
		if err := db.CancelIntermediateCA(r.Context(), r.PathValue("id")); err != nil {
			return err
		}
		s.audit(r, "certificate.intermediate.cancel", map[string]any{"id": r.PathValue("id")})
		writeJSON(w, 200, map[string]bool{"cancelled": true})
		return nil
	})
	route("GET /v1/certificate-authorities/offline-tool", func(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
		switch r.URL.Query().Get("platform") {
		case "windows":
			path := os.Getenv("HALOCTA_OFFLINE_CA_WINDOWS")
			if path == "" {
				path = "/opt/halocta/packages/halocta-offline-ca.exe"
			}
			file, err := os.Open(path)
			if err != nil {
				return enrollmentFault{503, "Windows 离线工具尚未安装"}
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil {
				return err
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="halocta-offline-ca.exe"`)
			http.ServeContent(w, r, "halocta-offline-ca.exe", info.ModTime(), file)
			return nil
		case "", "bash":
		default:
			return enrollmentFault{400, "未知离线工具平台"}
		}
		writeJSON(w, 200, map[string]string{"script": offlineCATool})
		return nil
	})
	route("GET /v1/certificate-authorities", s.enrollmentAuthorities)
	route("POST /v1/certificate-authorities", s.createAuthority)
	route("GET /v1/certificate-requests", func(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
		v, e := db.Enrollments(r.Context(), currentUser(r), certAdmin(r))
		if e == nil {
			var assets map[string]store.HTTPSAssetMetadata
			assets, e = s.certificateAssets(r)
			if e == nil {
				e = newInventoryCRLs(s.InventoryCRLDir).annotateRequests(v, assets)
			}
		}
		if e == nil {
			writeJSON(w, 200, v)
		}
		return e
	})
	route("POST /v1/certificate-requests/prepare", s.prepareOrSubmit)
	route("POST /v1/certificate-requests", s.prepareOrSubmit)
	route("POST /v1/certificate-requests/{id}/decision", s.decideEnrollment)
	route("GET /v1/certificate-requests/{id}/download", s.downloadEnrollment)
	route("GET /v1/certificates/{name}/download", s.downloadLegacy)
}
func (s *Server) enrollmentAuthorities(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
	certs, e := s.certStore().ListCerts(r.Context())
	if e != nil {
		return e
	}
	out := []map[string]any{}
	for _, v := range certs {
		c, e := parsePublicCertificate(v.CertPEM)
		if e != nil || !c.IsCA {
			continue
		}
		_, blob, e := s.storedCA(r.Context(), v.Name)
		ready := e == nil && blob != "" && currentCA(c)
		out = append(out, map[string]any{"name": v.Name, "key": keyLabel(c.PublicKey), "signing": ready, "subject": c.Subject.String(), "expires": c.NotAfter, "fingerprint": fingerprint(c.Raw)})
	}
	writeJSON(w, 200, out)
	return nil
}
func (s *Server) createAuthority(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
	var in struct {
		Name string
		PEM  string
		Days int
	}
	if e := decode(r, &in); e != nil {
		return invalid(e)
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 160 {
		return enrollmentFault{400, "enter a CA name"}
	}
	var ca *x509.Certificate
	var encrypted string
	if in.PEM != "" {
		var e error
		b, rest := pem.Decode([]byte(strings.TrimSpace(in.PEM)))
		if !strings.HasPrefix(strings.TrimSpace(in.PEM), "-----BEGIN CERTIFICATE-----") || b == nil || b.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
			return enrollmentFault{400, "upload exactly one public CA certificate"}
		}
		ca, e = parsePublicCertificate(in.PEM)
		if e != nil || !currentCA(ca) {
			return enrollmentFault{400, "invalid or expired CA certificate"}
		}
	} else {
		if in.Days < 1 || in.Days > 3650 {
			return enrollmentFault{400, "invalid CA lifetime"}
		}
		_, key, c, e := issueCert(in.Name, in.Days, true, nil, nil, nil)
		if e != nil {
			return e
		}
		ca = c
		encrypted, e = encryptKey(s.PKIPassphrase, asPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(key)))
		if e != nil {
			return e
		}
	}
	if e := db.InsertAuthority(r.Context(), store.CertRecord{Name: in.Name, Type: "ca", CertPEM: asPEM("CERTIFICATE", ca.Raw), KeyPEM: encrypted, Subject: ca.Subject.String(), Issuer: ca.Issuer.String(), NotAfter: ca.NotAfter}); e != nil {
		return e
	}
	s.audit(r, "certificate.authority.create", map[string]any{"name": in.Name})
	writeJSON(w, 201, map[string]string{"name": in.Name})
	return nil
}
func (s *Server) checkOwner(r *http.Request, owner string) error {
	if owner == "" || len(owner) > 160 || (!certAdmin(r) && owner != currentUser(r)) {
		return enrollmentFault{403, "request owner is not permitted"}
	}
	if owner == currentUser(r) {
		return nil
	}
	cfg, _, err := s.Store.LoadConfig(r.Context())
	if err != nil {
		return err
	}
	for _, u := range cfg.Users {
		if u.Username == owner && !u.Disabled {
			return nil
		}
	}
	return enrollmentFault{400, "owner must be an enabled local directory account"}
}

type requestDraft struct {
	SubjectDN string `json:"subjectDN,omitempty"`
	enrollmentInput
	Name       string   `json:"name"`
	Kind       string   `json:"kind"`
	Binding    string   `json:"binding"`
	SAN        []string `json:"san"`
	Issuer     string   `json:"issuer"`
	Signature  string   `json:"signature"`
	EKU        string   `json:"eku"`
	Enrollment string   `json:"enrollment"`
	Days       int      `json:"days"`
}

func (s *Server) prepareOrSubmit(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
	var in enrollmentInput
	if e := decode(r, &in); e != nil {
		return invalid(e)
	}
	preparing := strings.HasSuffix(r.URL.Path, "/prepare")
	if in.Delivery != "" && preparing {
		return invalid(errors.New("请先申请并签发证书，再到具体服务选择证书。需要平台保管私钥时请使用 holdKey。"))
	}
	if len(in.OriginService) > 160 || strings.ContainsFunc(in.OriginService, unicode.IsControl) || strings.TrimSpace(in.OriginService) != in.OriginService {
		return invalid(errors.New("服务名称格式无效"))
	}
	if len(in.Note) > 1600 {
		return enrollmentFault{400, "request note too long"}
	}
	if e := s.checkOwner(r, in.Owner); e != nil {
		return e
	}
	p, e := db.EnrollmentProfile(r.Context(), in.Template)
	if e != nil {
		return e
	}
	if in.OriginService != "" && (!certAdmin(r) || p.Scenario != "https" || in.Delivery != "") {
		return invalid(errors.New("请在管理员的 HTTPS 证书申请中指定来源服务"))
	}
	method := p.Enrollment
	if method == "choice" {
		method = in.Method
	}
	if (method != "managed" && method != "csr") || (in.Method != "" && method != in.Method) {
		return invalid(errors.New("choose an enrollment method allowed by the template"))
	}
	ca, blob, e := s.storedCA(r.Context(), p.Issuer)
	if e != nil || blob == "" || !currentCA(ca) {
		return enrollmentFault{409, "issuing CA is unavailable"}
	}
	n, e := buildNames(p, in)
	if e != nil {
		return invalid(e)
	}
	if in.HoldKey || in.Delivery != "" {
		if !certAdmin(r) || p.Scenario != "https" || !slices.Contains(p.Functions, "serverAuth") {
			return enrollmentFault{403, "managed delivery requires an administrator and an HTTPS template"}
		}
		if in.HoldKey && in.Delivery != "" {
			return invalid(errors.New("请选择签发后分配或指定交付服务"))
		}
		if method != "managed" {
			return invalid(errors.New("托管密钥需要模板允许平台生成服务私钥"))
		}
		if s.PKIPassphrase == "" {
			return enrollmentFault{503, "请先配置 PKI 密钥保护口令"}
		}
	}
	if in.Delivery != "" {
		db, ok := s.Store.(interface {
			HTTPSMembers(context.Context) ([]store.HTTPSMember, error)
		})
		if !ok {
			return enrollmentFault{503, "HTTPS delivery unavailable"}
		}
		members, err := db.HTTPSMembers(r.Context())
		if err != nil {
			return err
		}
		found := false
		for _, m := range members {
			if m.Service != in.Delivery {
				continue
			}
			found = true
			valid := slices.ContainsFunc(n.labels, func(v string) bool { return strings.EqualFold(v, "DNS:"+m.VerifyName) || v == "IP:"+m.VerifyName })
			if !valid {
				return invalid(fmt.Errorf("证书需要包含入口地址 %s", m.VerifyName))
			}
		}
		if !found {
			return invalid(errors.New("请选择已登记的 HTTPS 入口"))
		}
	}
	if preparing {
		if method != "managed" {
			return enrollmentFault{400, "this template requires a requester-generated CSR"}
		}
		if in.Key == "" {
			in.Key = p.Key
		}
		if !slices.Contains(p.AllowedKeys, in.Key) {
			return enrollmentFault{400, "key outside template"}
		}
		key, e := newSubjectKey(in.Key)
		if e != nil {
			return e
		}
		exts, e := n.extensions()
		if e != nil {
			return e
		}
		b, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: n.distinguishedName(p), ExtraExtensions: exts}, key)
		if e != nil {
			return e
		}
		der, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			return e
		}
		keyPEM := asPEM("PRIVATE KEY", der)
		var protected string
		if in.HoldKey || in.Delivery != "" {
			protected, e = encryptKey(s.PKIPassphrase, keyPEM)
			if e != nil {
				return e
			}
			keyPEM = ""
		}
		if e := db.PrepareEnrollment(r.Context(), fingerprint(b), currentUser(r), in.Owner, p, in.Delivery, protected); e != nil {
			return e
		}
		writeJSON(w, 200, map[string]string{"csr": asPEM("CERTIFICATE REQUEST", b), "key": keyPEM})
		return nil
	}
	csr, e := parseEnrollmentCSR(in.CSR, p, n)
	if e != nil {
		return invalid(e)
	}
	id := make([]byte, 16)
	if _, e := rand.Read(id); e != nil {
		return e
	}
	if in.Submission != "" {
		nonce, e := hex.DecodeString(in.Submission)
		if e != nil || len(nonce) != 16 {
			return enrollmentFault{400, "invalid submission identifier"}
		}
		id = nonce
	}
	csrPEM := asPEM("CERTIFICATE REQUEST", csr.Raw)
	in.CSR = ""
	in.Key = keyLabel(csr.PublicKey)
	d := requestDraft{SubjectDN: n.distinguishedName(p).String(), enrollmentInput: in, Name: n.subject, Kind: p.Scenario, Binding: n.subject, SAN: n.labels, Issuer: p.Issuer, Signature: p.Signature, EKU: strings.Join(p.Functions, " · "), Enrollment: method, Days: p.Days}
	draft, e := json.Marshal(d)
	if e != nil {
		return e
	}
	rec := store.EnrollmentRecord{ID: "REQ-" + hex.EncodeToString(id), Requester: currentUser(r), Owner: in.Owner, Template: p.Name, Revision: p.Revision, IssuerDigest: fingerprint(ca.Raw), Draft: draft, CSR: csrPEM, State: "pending", Delivery: in.Delivery, HoldKey: in.HoldKey}
	var prepared string
	if method == "managed" {
		prepared = fingerprint(csr.Raw)
	}
	if e := db.SubmitEnrollment(r.Context(), &rec, prepared); e != nil {
		if in.Delivery != "" && errors.Is(e, store.ErrEnrollmentConflict) {
			return enrollmentFault{409, "交付准备已失效或与原申请不一致。请重新申请并签发证书，再到服务详情选择证书。"}
		}
		return e
	}
	s.audit(r, "certificate.request", map[string]any{"id": rec.ID, "template": p.Name, "owner": in.Owner})
	writeJSON(w, 201, rec)
	return nil
}
func (s *Server) decideEnrollment(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
	var in struct{ State, Reason string }
	if e := decode(r, &in); e != nil {
		return invalid(e)
	}
	actor := currentUser(r)
	if in.State != "withdrawn" && !certAdmin(r) {
		return enrollmentFault{403, "administrator approval required"}
	}
	if in.State != "issued" && in.State != "withdrawn" && in.State != "rejected" {
		return enrollmentFault{400, "invalid decision"}
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.State == "rejected" && (in.Reason == "" || len(in.Reason) > 1600) {
		return enrollmentFault{400, "enter a rejection reason"}
	}
	id := r.PathValue("id")
	e := db.DecideEnrollment(r.Context(), id, func(rec *store.EnrollmentRecord, p store.EnrollmentProfile, public, blob string) error {
		if in.State == "withdrawn" && rec.Requester != actor {
			return enrollmentFault{403, "only the requester can withdraw"}
		}
		if rec.State != "pending" {
			return enrollmentFault{409, "request already decided"}
		}
		now := time.Now().UTC()
		rec.State = in.State
		rec.Reviewed = &now
		if in.State != "withdrawn" {
			rec.Reviewer = actor
		}
		if in.State == "rejected" {
			rec.Reason = in.Reason
		}
		if in.State != "issued" {
			return nil
		}
		if p.Revision != rec.Revision {
			return enrollmentFault{409, "template changed; submit a new request"}
		}
		var d requestDraft
		if e := json.Unmarshal(rec.Draft, &d); e != nil {
			return e
		}
		if rec.Owner == rec.Requester {
			if _, e := s.Store.LookupAdmin(r.Context(), rec.Requester); e != nil {
				return enrollmentFault{409, "requester account unavailable"}
			}
		} else {
			if e := s.checkOwner(r, rec.Owner); e != nil {
				return e
			}
		}
		return s.signEnrollment(rec, p, d, public, blob, actor, now)
	})
	if e != nil {
		return e
	}
	s.audit(r, "certificate."+in.State, map[string]any{"id": id})
	writeJSON(w, 200, map[string]string{"id": id})
	return nil
}
func (s *Server) signEnrollment(rec *store.EnrollmentRecord, p store.EnrollmentProfile, d requestDraft, public, blob, actor string, now time.Time) error {
	ca, e := parsePublicCertificate(public)
	if e != nil || !currentCA(ca) || fingerprint(ca.Raw) != rec.IssuerDigest {
		return enrollmentFault{409, "issuing CA changed or expired"}
	}
	key, e := s.caSigningKey(ca, blob)
	if e != nil {
		return enrollmentFault{409, "CA signing key unavailable"}
	}
	n, e := buildNames(p, d.enrollmentInput)
	if e != nil {
		return invalid(e)
	}
	csr, e := parseEnrollmentCSR(rec.CSR, p, n)
	if e != nil {
		return invalid(e)
	}
	leaf, e := issueEnrollment(p, n, csr, ca, key)
	if e != nil {
		return e
	}
	rec.CertPEM = asPEM("CERTIFICATE", leaf.Raw)
	rec.ChainPEM = asPEM("CERTIFICATE", ca.Raw)
	var meta map[string]any
	if e := json.Unmarshal(rec.Draft, &meta); e != nil {
		return e
	}
	meta["serial"] = strings.ToUpper(leaf.SerialNumber.Text(16))
	meta["fingerprint"] = fingerprint(leaf.Raw)
	meta["start"] = leaf.NotBefore
	meta["end"] = leaf.NotAfter
	meta["signature"] = leaf.SignatureAlgorithm.String()
	meta["reviewer"] = actor
	meta["requester"] = rec.Requester
	meta["requestId"] = rec.ID
	meta["requestedAt"] = rec.Created
	meta["reviewedAt"] = now
	rec.Certificate, e = json.Marshal(meta)
	return e
}
func downloadPEM(w http.ResponseWriter, filename, body string) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	fmt.Fprint(w, body)
}
func (s *Server) downloadEnrollment(w http.ResponseWriter, r *http.Request, db enrollmentStore) error {
	v, e := db.Enrollment(r.Context(), r.PathValue("id"))
	if e != nil {
		return e
	}
	if !certAdmin(r) && currentUser(r) != v.Requester && currentUser(r) != v.Owner {
		return pgx.ErrNoRows
	}
	if v.State != "issued" {
		return enrollmentFault{409, "certificate has not been issued"}
	}
	if r.URL.Query().Get("chain") == "1" {
		downloadPEM(w, v.ID+"-chain.pem", v.CertPEM+v.ChainPEM)
	} else {
		downloadPEM(w, v.ID+".crt", v.CertPEM)
	}
	return nil
}
func (s *Server) downloadLegacy(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
	certs, e := s.certStore().ListCerts(r.Context())
	if e != nil {
		return e
	}
	for _, v := range certs {
		if v.Name == r.PathValue("name") {
			c, e := parsePublicCertificate(v.CertPEM)
			if e != nil {
				return e
			}
			if !c.IsCA && !certAdmin(r) {
				return pgx.ErrNoRows
			}
			downloadPEM(w, "certificate.crt", asPEM("CERTIFICATE", c.Raw))
			return nil
		}
	}
	return pgx.ErrNoRows
}

// Service associations and custody information are administrative metadata.
func (s *Server) certificateAssets(r *http.Request) (map[string]store.HTTPSAssetMetadata, error) {
	if !certAdmin(r) {
		return nil, nil
	}
	db, ok := s.Store.(httpsAssetStore)
	if !ok {
		return nil, nil
	}
	return db.HTTPSCertificateAssets(r.Context())
}

func (s *Server) legacyInventory(w http.ResponseWriter, r *http.Request, _ enrollmentStore) error {
	rows, e := s.certStore().ListCerts(r.Context())
	if e != nil {
		return e
	}
	assets, e := s.certificateAssets(r)
	if e != nil {
		return e
	}
	lists := newInventoryCRLs(s.InventoryCRLDir)
	issuers := make(map[string][]*x509.Certificate)
	if lists.dir != "" {
		for _, v := range rows {
			if ca, err := parsePublicCertificate(v.CertPEM); err == nil && ca.IsCA {
				key := string(ca.RawSubject)
				issuers[key] = append(issuers[key], ca)
			}
		}
	}
	out := []map[string]any{}
	for _, v := range rows {
		c, e := parsePublicCertificate(v.CertPEM)
		if e != nil || (!certAdmin(r) && !c.IsCA) {
			continue
		}
		san := []string{}
		for _, n := range c.DNSNames {
			san = append(san, "DNS:"+n)
		}
		for _, ip := range c.IPAddresses {
			san = append(san, "IP:"+ip.String())
		}
		for _, u := range c.URIs {
			san = append(san, "URI:"+u.String())
		}
		for _, mail := range c.EmailAddresses {
			san = append(san, "email:"+mail)
		}
		uses := []string{}
		for _, usage := range c.ExtKeyUsage {
			for name, num := range enrollmentEKU {
				if num == usage {
					uses = append(uses, name)
				}
			}
		}
		fp := fingerprint(c.Raw)
		asset, hasAsset := assets["external:"+fp]
		candidates := issuers[string(c.RawIssuer)]
		if lists.dir != "" && hasAsset && asset.IssuerChain != "" {
			if scoped, err := servicePEM(asset.IssuerChain); err == nil {
				candidates = append(scoped, candidates...)
			}
		}
		entry := map[string]any{"legacyName": v.Name, "revocation": lists.lookup(c, candidates), "name": c.Subject.CommonName, "kind": v.Type, "binding": v.Name, "issuer": c.Issuer.CommonName, "san": san, "template": "", "start": c.NotBefore, "end": c.NotAfter, "serial": strings.ToUpper(c.SerialNumber.Text(16)), "fingerprint": fp, "key": keyLabel(c.PublicKey), "signature": c.SignatureAlgorithm.String(), "eku": strings.Join(uses, " · ")}
		if hasAsset && v.Type == "https" {
			entry["assetId"], entry["managed"], entry["services"] = asset.ID, asset.HasKey, asset.Services
		}
		out = append(out, entry)
	}
	writeJSON(w, 200, out)
	return nil
}
