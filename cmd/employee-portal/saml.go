package main

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crewjam/saml"
	"github.com/jackc/pgx/v5"
	dsig "github.com/russellhaering/goxmldsig"
	"halocta/internal/model"
)

const (
	publicSAMLPath = "/sso/saml/"
	legacySAMLPath = base + "saml/"
	// This same-origin binding endpoint receives the existing path-scoped session
	// cookies. A 307 preserves both the signed Redirect query and POST binding.
	samlSessionPath       = oidcPath + "/saml/"
	maxSAMLRequestBytes   = 64 << 10
	maxSAMLRelayPathBytes = 2048
)

func (p *portal) registerSAML(m *http.ServeMux) {
	m.HandleFunc("GET "+adfsPath+"saml/metadata", p.spMetadata)
	m.HandleFunc("POST "+adfsPath+"saml/acs", p.adfsCallback)
	for _, prefix := range []string{publicSAMLPath, legacySAMLPath} {
		m.HandleFunc("GET "+prefix+"{app}/metadata", p.publicSAMLSettings)
		m.HandleFunc("GET "+prefix+"{app}/logout", p.applicationLogout)
		m.HandleFunc("POST "+prefix+"{app}/logout", p.applicationLogout)
		m.HandleFunc("GET "+prefix+"{app}/signing.cer", p.publicSAMLSettings)
	}
	for _, prefix := range []string{publicSAMLPath, legacySAMLPath, samlSessionPath} {
		m.HandleFunc("GET "+prefix+"{app}/sso", p.applicationSAML)
		m.HandleFunc("POST "+prefix+"{app}/sso", p.applicationSAML)
	}
}
func (s *oidcProvider) upstreamSAML(issuer, raw string) (*saml.ServiceProvider, error) {
	root := strings.TrimSuffix(issuer, oidcPath) + adfsPath + "saml/"
	meta, err := url.Parse(root + "metadata")
	if err != nil {
		return nil, err
	}
	acs, _ := url.Parse(root + "acs")
	sp := &saml.ServiceProvider{EntityID: meta.String(), MetadataURL: *meta, AcsURL: *acs, Key: s.samlKey, Certificate: s.samlCert, SignatureMethod: dsig.RSASHA256SignatureMethod, AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding}, MetadataOmitValidUntil: true, AuthnNameIDFormat: saml.UnspecifiedNameIDFormat, RejectUnknownConditions: true, RejectExpiredIDPMetadata: true, RejectSHA1Signatures: true, RequireSignedResponseForCBC: true}
	if raw != "" {
		sp.IDPMetadata, err = model.ParseSAMLMetadata(raw, true)
	}
	return sp, err
}
func samlRedirect(sp *saml.ServiceProvider, state string) (string, string, error) {
	if sp.IDPMetadata == nil {
		return "", "", errors.New("missing IdP")
	}
	req, e := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if e != nil {
		return "", "", e
	}
	u, e := req.Redirect(state, sp)
	if e != nil {
		return "", "", e
	}
	return u.String(), req.ID, nil
}
func writeMetadata(w http.ResponseWriter, md *saml.EntityDescriptor) {
	buf, e := xml.MarshalIndent(md, "", "  ")
	if e != nil {
		http.Error(w, "元数据不可用", 500)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Content-Disposition", `attachment; filename="halocta-metadata.xml"`)
	w.Write(buf)
}
func (p *portal) spMetadata(w http.ResponseWriter, r *http.Request) {
	sp, e := p.sso.upstreamSAML(p.sso.requestIssuer(r), "")
	if e != nil {
		http.Error(w, "元数据不可用", 503)
		return
	}
	writeMetadata(w, sp.Metadata())
}
func (s *oidcProvider) samlIdentity(issuer, raw, requestID, response string) (string, string, error) {
	invalid := errors.New("invalid SAML identity")
	sp, e := s.upstreamSAML(issuer, raw)
	if e != nil || sp.IDPMetadata == nil || requestID == "" {
		return "", "", invalid
	}
	data, e := base64.StdEncoding.DecodeString(response)
	if e != nil {
		return "", "", invalid
	}
	a, e := sp.ParseXMLResponse(data, []string{requestID}, sp.AcsURL)
	if e != nil {
		return "", "", e
	}
	if a.Issuer.Value != sp.IDPMetadata.EntityID || a.Subject == nil || a.Conditions == nil || len(a.Conditions.AudienceRestrictions) == 0 || len(a.AuthnStatements) == 0 {
		return "", "", invalid
	}
	confirmed := false
	for _, c := range a.Subject.SubjectConfirmations {
		d := c.SubjectConfirmationData
		if c.Method == "urn:oasis:names:tc:SAML:2.0:cm:bearer" && d != nil && d.InResponseTo == requestID && d.Recipient == sp.AcsURL.String() && !d.NotOnOrAfter.IsZero() && time.Now().Before(d.NotOnOrAfter.Add(saml.MaxClockSkew)) {
			confirmed = true
		}
	}
	if !confirmed {
		return "", "", invalid
	}
	var sam, sid string
	for _, st := range a.AttributeStatements {
		for _, attr := range st.Attributes {
			var out *string
			switch attr.Name {
			case "halocta_sam", "http://schemas.microsoft.com/ws/2008/06/identity/claims/windowsaccountname":
				out = &sam
			case "halocta_sid", "http://schemas.microsoft.com/ws/2008/06/identity/claims/primarysid":
				out = &sid
			default:
				continue
			}
			if *out != "" || len(attr.Values) != 1 || strings.TrimSpace(attr.Values[0].Value) == "" {
				return "", "", invalid
			}
			*out = attr.Values[0].Value
			if strings.HasSuffix(attr.Name, "/windowsaccountname") {
				if _, account, ok := strings.Cut(*out, "\\"); ok {
					*out = account
				}
			}
		}
	}
	if sam == "" || sid == "" {
		return "", "", invalid
	}
	return sam, sid, nil
}

type registeredSP struct{ md *saml.EntityDescriptor }

func (s registeredSP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if s.md.EntityID != id {
		return nil, os.ErrNotExist
	}
	return s.md, nil
}
func (s *oidcProvider) applicationIDP(issuer string, c ssoClient, publicPath bool) (*saml.IdentityProvider, error) {
	md, e := model.ParseSAMLMetadata(c.Metadata, false)
	if e != nil {
		return nil, e
	}
	idp, err := s.publicIDP(issuer, c.ID, publicPath)
	if err != nil {
		return nil, err
	}
	idp.ServiceProviderProvider = registeredSP{md}
	signed := md.SPSSODescriptors[0].AuthnRequestsSigned
	idp.WantAuthnRequestsSigned = signed != nil && *signed
	return idp, nil
}

func (s *oidcProvider) publicIDP(issuer, id string, publicPath bool) (*saml.IdentityProvider, error) {
	prefix := legacySAMLPath
	if publicPath {
		prefix = publicSAMLPath
	}
	root := strings.TrimSuffix(issuer, oidcPath) + prefix + url.PathEscape(id) + "/"
	meta, e := url.Parse(root + "metadata")
	if e != nil {
		return nil, e
	}
	login, _ := url.Parse(root + "sso")
	logout, _ := url.Parse(root + "logout")
	return &saml.IdentityProvider{Key: s.samlKey, Certificate: s.samlCert, MetadataURL: *meta, SSOURL: *login, LogoutURL: *logout, LogoutBindings: []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding}, SignatureMethod: dsig.RSASHA256SignatureMethod, StrictACSBinding: true, RejectSHA1Signatures: true, EnforceRequestedAuthnContext: true, EnforceNameIDPolicy: true, NameIDFormats: []saml.NameIDFormat{saml.PersistentNameIDFormat, saml.TransientNameIDFormat}}, nil
}

type samlApplicationFlow struct {
	App, Issuer        string
	PublicPath         bool `json:",omitempty"`
	Trust              [32]byte
	RequestXML         []byte
	Relay, ACS, Remote string
	ACSIndex           int
}

func (p *portal) samlApp(r *http.Request, id string) (ssoClient, bool) {
	clients, e := p.sso.registrations(r.Context(), id)
	if e == nil {
		for _, c := range clients {
			if c.ID == id && c.Protocol == "saml" {
				return c, true
			}
		}
	}
	return ssoClient{}, false
}

func (p *portal) publicSAMLSettings(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("app")
	var raw string
	if registry, ok := p.sso.registry.(interface {
		SAMLMetadataRegistration(context.Context, string) (string, error)
	}); ok {
		var err error
		raw, err = registry.SAMLMetadataRegistration(r.Context(), id)
		if errors.Is(err, pgx.ErrNoRows) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "读取应用配置失败", 503)
			return
		}
	} else {
		c, ok := p.samlApp(r, id)
		if !ok {
			http.NotFound(w, r)
			return
		}
		raw = c.Metadata
	}
	if strings.HasSuffix(r.URL.Path, "/signing.cer") {
		w.Header().Set("Content-Type", "application/pkix-cert")
		w.Header().Set("Content-Disposition", `attachment; filename="halocta-idp-signing.cer"`)
		w.Write(p.sso.samlCert.Raw)
		return
	}
	idp, e := p.sso.publicIDP(p.sso.requestIssuer(r), id, strings.HasPrefix(r.URL.Path, publicSAMLPath))
	if e != nil {
		http.Error(w, "元数据不可用", 503)
		return
	}
	if raw != "" {
		md, e := model.ParseSAMLMetadata(raw, false)
		if e != nil {
			http.Error(w, "SP 元数据无效或已过期", 409)
			return
		}
		signed := md.SPSSODescriptors[0].AuthnRequestsSigned
		idp.WantAuthnRequestsSigned = signed != nil && *signed
	}
	md := idp.Metadata()
	md.ValidUntil = time.Time{}
	writeMetadata(w, md)
}

// Some SPs put the entire previous page in RelayState after a session timeout.
// Support local paths by default. Explicit false selects the strict binding limit.
// Inspect a copy. The original value is echoed verbatim to the registered ACS.
func (c ssoClient) samlLoginRelayError(relay string) string {
	limit := saml.MaxRelayStateLength
	if c.AllowLongRelayPath == nil || *c.AllowLongRelayPath {
		limit = maxSAMLRelayPathBytes
	}
	if len(relay) > limit {
		return fmt.Sprintf("RelayState 长度为 %d 字节，此应用最多允许 %d 字节。请从应用首页重新登录。", len(relay), limit)
	}
	// JSON storage and HTML form submission cannot round-trip these values.
	if !utf8.ValidString(relay) || strings.ContainsAny(relay, "\x00\r\n") {
		return "RelayState 含有无效字符，请从应用首页重新登录。"
	}
	if len(relay) <= saml.MaxRelayStateLength {
		return ""
	}
	u, err := url.Parse(relay)
	if err != nil || !strings.HasPrefix(relay, "/") || strings.HasPrefix(relay, "//") ||
		strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.Path, "/%") ||
		strings.Contains(u.Path, "\\") || strings.IndexFunc(u.Path, unicode.IsControl) >= 0 {
		return "超过 80 字节的 RelayState 只允许使用应用内路径，请从应用首页重新登录。"
	}
	return ""
}

func (p *portal) applicationSAML(w http.ResponseWriter, r *http.Request) {
	c, ok := p.samlApp(r, r.PathValue("app"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	issuer := p.sso.requestIssuer(r)
	publicPath := !strings.HasPrefix(r.URL.Path, legacySAMLPath)
	idp, e := p.sso.applicationIDP(issuer, c, publicPath)
	if e != nil {
		http.Error(w, "应用的 SAML 信任无效", 403)
		return
	}
	if idp.SSOURL.Host != r.Host || len(r.URL.RawQuery) > 64<<10 {
		http.Error(w, "登录入口无效", 400)
		return
	}
	if strings.HasPrefix(r.URL.Path, publicSAMLPath) && (r.Method == http.MethodPost || r.URL.Query().Has("SAMLRequest")) {
		next := url.URL{Path: samlSessionPath + c.ID + "/sso", RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, next.String(), http.StatusTemporaryRedirect)
		return
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("SAMLRequest") == "" {
		http.Error(w, "缺少 SAMLRequest，请从应用的单点登录按钮重新进入。", http.StatusBadRequest)
		return
	}
	req, e := saml.NewIdpAuthnRequest(idp, r)
	if e != nil {
		http.Error(w, "无法读取 SAMLRequest，请从应用重新发起登录。", http.StatusBadRequest)
		return
	}
	if n := len(req.RequestBuffer); n > maxSAMLRequestBytes {
		http.Error(w, fmt.Sprintf("SAML 登录请求正文为 %d 字节，最多允许 64 KiB。", n), http.StatusBadRequest)
		return
	}
	if msg := c.samlLoginRelayError(req.RelayState); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	if err := req.Validate(); err != nil {
		http.Error(w, samlLoginError(err), http.StatusBadRequest)
		return
	}
	if req.ACSEndpoint.Binding != saml.HTTPPostBinding {
		http.Error(w, "ACS 回调须使用 HTTP-POST 绑定。", http.StatusBadRequest)
		return
	}
	if dest := req.Request.AssertionConsumerServiceURL; dest != "" && dest != req.ACSEndpoint.Location {
		http.Error(w, "ACS 地址未登记", 400)
		return
	}
	if err := p.state.put(r.Context(), "saml-replay", digest(c.ID+"\x00"+req.Request.ID), true, req.Request.IssueInstant.Add(saml.MaxIssueDelay)); err != nil {
		http.Error(w, "登录请求已使用，请从应用重新进入", 400)
		return
	}
	// Serialize only the validated request and registered reply endpoint. Private
	// signing keys are reconstructed from the receiving node's provisioned keys.
	wire, e := xml.Marshal(req.Request)
	if e != nil {
		http.Error(w, "请求无法保存", 400)
		return
	}
	f := &samlApplicationFlow{App: c.ID, Issuer: issuer, PublicPath: publicPath, Trust: digest(c.Metadata), RequestXML: wire, Relay: req.RelayState, Remote: r.RemoteAddr, ACS: req.ACSEndpoint.Location, ACSIndex: req.ACSEndpoint.Index}
	s, logged := p.who(r)
	force := req.Request.ForceAuthn != nil && *req.Request.ForceAuthn
	if logged && !force {
		p.issueSAML(w, r, f, s)
		return
	}
	if req.Request.IsPassive != nil && *req.Request.IsPassive {
		http.Error(w, "此请求需要已有的登录会话", 403)
		return
	}
	p.beginApplicationLogin(w, r, loginFlow{SAML: f, ForceLogin: force})
}

// Use fixed messages: library errors may contain values from the incoming request.
func samlLoginError(err error) string {
	switch {
	case errors.Is(err, saml.ErrUnknownServiceProvider):
		return "请求的 Issuer 与已登记的 SP Entity ID 不一致，请核对协议、端口和末尾斜杠。"
	case errors.Is(err, saml.ErrUnknownAssertionConsumerService):
		return "找不到请求指定的 ACS 回调，请核对完整地址（包括查询参数）或 ACS 索引。"
	case errors.Is(err, saml.ErrDestinationMismatch):
		return "请求的 Destination 与 Halocta Auth 单点登录 URL 不一致，请从接入配置复制完整地址。"
	case errors.Is(err, saml.ErrExpired), errors.Is(err, saml.ErrNotYetValid):
		return "登录请求超出有效时间，请从应用重新登录；如果持续出现，请核对应用与 Halocta Auth 的系统时间。"
	case errors.Is(err, saml.ErrInvalidSignature), errors.Is(err, saml.ErrInvalidCertificate), errors.Is(err, saml.ErrUntrustedCertificate):
		return "登录请求签名校验失败，请核对 SP 请求签名设置和 SP 签名公钥证书。"
	case errors.Is(err, saml.ErrMissingElement):
		return "SAML 请求缺少必需字段，请核对请求 ID 和 Issuer。"
	case errors.Is(err, saml.ErrUnsupported):
		return "登录请求使用了不支持的协议参数，请核对 SAML 2.0 版本及 ACS 的 HTTP-POST 绑定。"
	default:
		return "SAML 登录请求未通过校验，请从应用重新发起登录。"
	}
}

var samlForm = template.Must(template.New("post").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>正在返回应用 · Halocta Portal</title><link rel="stylesheet" href="/employee/halocta-theme.css"><link rel="stylesheet" href="/employee/portal.css"><main><section class="card"><h1>正在返回应用</h1><p class="sub">如果页面没有自动跳转，请选择继续。</p><form method="post" action="{{.URL}}"><input type="hidden" name="SAMLResponse" value="{{.SAMLResponse}}">{{if .RelayState}}<input type="hidden" name="RelayState" value="{{.RelayState}}">{{end}}<button class="primary">继续</button></form></section></main><script src="/employee/saml-submit.js"></script></html>`))

func (p *portal) issueSAML(w http.ResponseWriter, r *http.Request, f *samlApplicationFlow, s session) {
	c, ok := p.samlApp(r, f.App)
	groups, allowed := p.ssoGroups(r.Context(), s)
	if ok && (!allowed || !c.allows(s.Source, groups)) {
		if err := p.record(r.Context(), s.person, "SAML · "+c.ID, "denied"); err != nil {
			http.Error(w, "登录记录暂不可用", 503)
			return
		}
		http.Error(w, "此账号未获准访问应用", 403)
		return
	}
	if !ok || digest(c.Metadata) != f.Trust || f.Issuer != p.sso.requestIssuer(r) {
		http.Error(w, "此账号未获准访问应用或信任已变更", 403)
		return
	}
	// The operator may have disabled long paths while the user was signing in.
	if msg := c.samlLoginRelayError(f.Relay); msg != "" {
		http.Error(w, msg, http.StatusBadRequest)
		return
	}
	idp, e := p.sso.applicationIDP(f.Issuer, c, f.PublicPath)
	if e != nil {
		http.Error(w, "应用元数据无效", 403)
		return
	}
	md := idp.ServiceProviderProvider.(registeredSP).md
	role := &md.SPSSODescriptors[0]
	req := &saml.IdpAuthnRequest{IDP: idp, SPSSODescriptor: role, ServiceProviderMetadata: md, HTTPRequest: &http.Request{RemoteAddr: f.Remote}, RelayState: f.Relay, Now: time.Now()}
	if e = xml.Unmarshal(f.RequestXML, &req.Request); e != nil {
		http.Error(w, "无效的登录请求", 400)
		return
	}
	for i := range role.AssertionConsumerServices {
		ep := &role.AssertionConsumerServices[i]
		if ep.Location == f.ACS && ep.Index == f.ACSIndex && ep.Binding == saml.HTTPPostBinding {
			req.ACSEndpoint = ep
			break
		}
	}
	if req.ACSEndpoint == nil {
		http.Error(w, "应用回调已变更", 403)
		return
	}
	format := saml.PersistentNameIDFormat
	name := subject(s.person)
	if policy := req.Request.NameIDPolicy; policy != nil && policy.Format != nil && *policy.Format == string(saml.TransientNameIDFormat) {
		format = saml.TransientNameIDFormat
		name = token()
	}
	sess := saml.Session{ID: token(), Index: token(), CreateTime: s.Until.Add(-15 * time.Minute), ExpireTime: s.Until, NameID: name, NameIDFormat: string(format), UserName: s.User, Groups: groups.Mapped}
	if s.FederationRevision != 0 {
		sess.AuthnContextClassRef = "urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"
	}
	if e := (saml.DefaultAssertionMaker{}).MakeAssertion(req, &sess); e != nil {
		http.Error(w, "应用要求的身份格式或认证方式无法满足", 403)
		return
	}
	if c.UsernameAttribute != "" {
		if strings.TrimSpace(s.User) == "" {
			http.Error(w, "当前会话缺少登录账号，请重新登录", http.StatusForbidden)
			return
		}
		setSAMLUsername(req.Assertion, c.UsernameAttribute, s.User)
	}
	if err := req.CheckRequestSubject(); err != nil {
		http.Error(w, "账号与应用请求不匹配", 403)
		return
	}
	form, e := req.PostBinding()
	if e != nil {
		http.Error(w, "无法签发应用身份响应", 500)
		return
	}
	binding := newSAMLSessionLink(idp.MetadataURL.String(), md.EntityID, name, sess.Index, cookieHash(r, "halocta_employee"))
	if err := p.state.put(r.Context(), "saml-session", digest(sess.Index), binding, s.Until); err != nil {
		http.Error(w, "无法保存应用会话，请重新登录", 503)
		return
	}
	if err := p.record(r.Context(), s.person, "SAML · "+c.ID, "success"); err != nil {
		http.Error(w, "登录记录暂不可用", 503)
		return
	}
	dest, _ := url.Parse(form.URL)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; form-action https://"+dest.Host+"; base-uri 'none'; frame-ancestors 'none'")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = samlForm.Execute(w, form)
}

// DefaultAssertionMaker emits one attribute statement. A requested attribute
// can already appear there; reuse its NameFormat and emit it just once.
func setSAMLUsername(assertion *saml.Assertion, name, username string) {
	statement := &assertion.AttributeStatements[0]
	attr := saml.Attribute{Name: name, NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:unspecified"}
	if u, err := url.Parse(name); err == nil && u.IsAbs() {
		attr.NameFormat = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
	}
	statement.Attributes = slices.DeleteFunc(statement.Attributes, func(existing saml.Attribute) bool {
		if existing.Name != name {
			return false
		}
		attr = existing
		return true
	})
	attr.Values = []saml.AttributeValue{{Type: "xs:string", Value: username}}
	statement.Attributes = append(statement.Attributes, attr)
}
