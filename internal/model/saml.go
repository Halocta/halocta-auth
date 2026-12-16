package model

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/crewjam/saml"
)

// ParseSAMLMetadata accepts an explicitly trusted metadata file for one partner.
func ParseSAMLMetadata(raw string, upstream bool) (*saml.EntityDescriptor, error) {
	var md saml.EntityDescriptor
	if len(raw) > 512<<10 || xml.Unmarshal([]byte(raw), &md) != nil || strings.TrimSpace(md.EntityID) == "" || (!md.ValidUntil.IsZero() && !md.ValidUntil.After(time.Now())) {
		return nil, errors.New("SAML 元数据无效或已过期，请导入单个实体的 XML 文件")
	}
	validRole := func(r saml.RoleDescriptor) bool {
		return slices.Contains(strings.Fields(r.ProtocolSupportEnumeration), "urn:oasis:names:tc:SAML:2.0:protocol") && (r.ValidUntil == nil || r.ValidUntil.After(time.Now()))
	}
	if upstream {
		if len(md.IDPSSODescriptors) != 1 {
			return nil, errors.New("请选择包含 IdP 登录服务的元数据")
		}
		role := md.IDPSSODescriptors[0]
		if !validRole(role.RoleDescriptor) {
			return nil, errors.New("IdP 未提供有效的 SAML 2.0 服务")
		}
		certOK := false
		for _, k := range role.KeyDescriptors {
			if k.Use != "" && k.Use != "signing" {
				continue
			}
			for _, c := range k.KeyInfo.X509Data.X509Certificates {
				der, e := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if e == nil {
					cert, e := x509.ParseCertificate(der)
					if e == nil && time.Now().Before(cert.NotAfter) && !time.Now().Before(cert.NotBefore) {
						certOK = true
					}
				}
			}
		}
		sp := saml.ServiceProvider{IDPMetadata: &md}
		if !certOK || !secureSSOURL(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)) {
			return nil, errors.New("IdP 元数据须包含有效的签名证书和 HTTPS Redirect 登录地址")
		}
	} else {
		if len(md.SPSSODescriptors) != 1 || !validRole(md.SPSSODescriptors[0].RoleDescriptor) {
			return nil, errors.New("请选择包含 SAML 2.0 SP 服务的应用元数据")
		}
		found := false
		for _, e := range md.SPSSODescriptors[0].AssertionConsumerServices {
			if e.Binding == saml.HTTPPostBinding {
				if !secureSSOURL(e.Location) {
					return nil, errors.New("ACS 必须使用 HTTPS")
				}
				found = true
			}
		}
		if !found {
			return nil, errors.New("应用元数据须包含 HTTP-POST ACS 地址")
		}
	}
	return &md, nil
}

// ManualSPSettings preserves the editable fields while issuing always uses the
// same validated partner metadata as the XML import path.
type ManualSPSettings struct {
	Entity             string `json:"entity_id"`
	ACS                string `json:"acs_url"`
	LogoutURL          string `json:"logout_url,omitempty"`
	AllowUnsignedLogin bool   `json:"allow_unsigned_login,omitempty"`
	SigningCertificate string `json:"signing_certificate,omitempty"`
}

func (sp ManualSPSettings) Metadata() (string, error) {
	if sp.Entity != "" {
		u, err := url.Parse(sp.Entity)
		if err != nil || !u.IsAbs() || len(sp.Entity) > 2048 || strings.IndexFunc(sp.Entity, unicode.IsSpace) >= 0 {
			return "", errors.New("SP Entity ID 必须是完整的 URI")
		}
	}
	if sp.ACS != "" && !secureSSOURL(sp.ACS) {
		return "", errors.New("ACS 必须是完整的 HTTPS 地址")
	}
	role := saml.SPSSODescriptor{}
	role.ProtocolSupportEnumeration = "urn:oasis:names:tc:SAML:2.0:protocol"
	if sp.LogoutURL != "" {
		if !secureSSOURL(sp.LogoutURL) {
			return "", errors.New("SP 登出回调必须是完整的 HTTPS 地址")
		}
		role.SingleLogoutServices = []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: sp.LogoutURL}}
	}
	if sp.SigningCertificate != "" {
		raw := strings.TrimSpace(sp.SigningCertificate)
		b, rest := pem.Decode([]byte(raw))
		if !strings.HasPrefix(raw, "-----BEGIN CERTIFICATE-----") || b == nil || b.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
			return "", errors.New("请提供一个 PEM 格式的 SP 签名公钥证书")
		}
		cert, err := x509.ParseCertificate(b.Bytes)
		if err != nil || time.Now().Before(cert.NotBefore) || time.Now().After(cert.NotAfter) {
			return "", errors.New("SP 签名证书无效或已过期")
		}
		signed := !sp.AllowUnsignedLogin
		role.AuthnRequestsSigned = &signed
		role.KeyDescriptors = []saml.KeyDescriptor{{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(cert.Raw)}}}}}}
	}
	if sp.Entity == "" || sp.ACS == "" {
		return "", nil
	}
	role.AssertionConsumerServices = []saml.IndexedEndpoint{{Binding: saml.HTTPPostBinding, Location: sp.ACS, Index: 0}}
	md := saml.EntityDescriptor{EntityID: sp.Entity, SPSSODescriptors: []saml.SPSSODescriptor{role}}
	data, err := xml.Marshal(md)
	return string(data), err
}
