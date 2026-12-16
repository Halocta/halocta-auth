package model

import (
	"crypto/x509"
	"errors"
	"net/url"
	"strings"
)

type ADFSConnection struct {
	Protocol  string `json:"protocol,omitempty"`
	Metadata  string `json:"metadata_xml,omitempty"`
	Enabled   bool   `json:"enabled"`
	Issuer    string `json:"issuer"`
	ClientID  string `json:"client_id"`
	Resource  string `json:"resource"`
	Source    string `json:"source"`
	CA        string `json:"ca_pem,omitempty"`
	Revision  int64  `json:"revision"`
	HasSecret bool   `json:"has_secret"`
	Secret    string `json:"-"`
}

func (c ADFSConnection) Validate() error {
	if c.Protocol == "saml" {
		if c.Source == "" || c.Source == "local" {
			return errors.New("请选择 AD 身份源")
		}
		_, e := ParseSAMLMetadata(c.Metadata, true)
		return e
	}
	if c.Protocol != "" && c.Protocol != "oidc" {
		return errors.New("未知的登录协议")
	}
	u, err := url.Parse(c.Issuer)
	if !secureSSOURL(c.Issuer) || err != nil || u.RawQuery != "" || u.ForceQuery || strings.HasSuffix(c.Issuer, "/") {
		return errors.New("请填写 AD FS 发布的 HTTPS Issuer，例如 https://fs.example.com/adfs")
	}
	if c.ClientID == "" || len(c.ClientID) > 512 || c.Resource == "" || len(c.Resource) > 2048 || c.Source == "" || c.Source == "local" {
		return errors.New("请填写 Client ID、Web API 标识并选择 AD 身份源")
	}
	if c.CA != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CA)) {
		return errors.New("无法读取 CA 证书，请使用 PEM 格式")
	}
	return nil
}
