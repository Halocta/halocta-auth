package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/crewjam/saml"
)

// Store only digests of the participant, subject and portal session credential.
// The SP gets a random SessionIndex, never a portal session credential.
type samlSessionLink struct {
	Party   string `json:"party"`
	Subject string `json:"subject"`
	Index   string `json:"index"`
	Session string `json:"session"`
}

func newSAMLSessionLink(idp, sp, name, index string, sessionKey [32]byte) samlSessionLink {
	party := digest(idp + "\x00" + sp)
	subject := digest(name)
	return samlSessionLink{hex.EncodeToString(party[:]), hex.EncodeToString(subject[:]), index, hex.EncodeToString(sessionKey[:])}
}

// A signed request without SessionIndex targets all the subject's sessions at
// the requesting participant. Rows expire with the portal session and make a
// subsequent, independently signed logout for an ended session idempotent.
func (s *authState) endSAMLSessions(ctx context.Context, target samlSessionLink, indexes []string) (matched, partial bool, err error) {
	if s.pool != nil {
		err = s.pool.QueryRow(ctx, `
WITH matched AS (
 SELECT value->>'session' AS session FROM public.sso_auth_state
 WHERE kind='saml-session' AND expires_at>now() AND value->>'party'=$1 AND value->>'subject'=$2
 AND (cardinality($3::text[])=0 OR value->>'index'=ANY($3))
), ended AS (
 DELETE FROM public.sso_auth_state WHERE kind='session' AND key IN (SELECT decode(session,'hex') FROM matched)
)
SELECT EXISTS(SELECT FROM matched), EXISTS(
 SELECT FROM public.sso_auth_state WHERE kind='saml-session' AND expires_at>now()
 AND value->>'session' IN (SELECT session FROM matched) AND value->>'party'<>$1
)`, target.Party, target.Subject, indexes).Scan(&matched, &partial)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	ended := make(map[string]bool)
	var links []samlSessionLink
	for _, entry := range s.buckets["saml-session"] {
		var link samlSessionLink
		if !entry.expiry.After(now) || json.Unmarshal(entry.value, &link) != nil {
			continue
		}
		links = append(links, link)
		if link.Party == target.Party && link.Subject == target.Subject && (len(indexes) == 0 || slices.Contains(indexes, link.Index)) {
			key, e := hex.DecodeString(link.Session)
			if e != nil || len(key) != 32 {
				continue
			}
			delete(s.buckets["session"], [32]byte(key))
			ended[link.Session] = true
		}
	}
	for _, link := range links {
		if ended[link.Session] && link.Party != target.Party {
			return true, true, nil
		}
	}
	return len(ended) > 0, false, nil
}

func (p *portal) applicationLogout(w http.ResponseWriter, r *http.Request) {
	c, ok := p.samlApp(r, r.PathValue("app"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	idp, err := p.sso.applicationIDP(p.sso.requestIssuer(r), c, strings.HasPrefix(r.URL.Path, publicSAMLPath))
	if err != nil {
		http.Error(w, "应用的 SAML 信任无效", 403)
		return
	}
	if idp.LogoutURL.Host != r.Host || len(r.URL.RawQuery) > 64<<10 {
		http.Error(w, "登出入口无效", 400)
		return
	}
	req, err := saml.NewIdpLogoutRequest(idp, r)
	if err != nil || len(req.RequestBuffer) > 64<<10 || len(req.RelayState) > 80 || req.Validate() != nil {
		http.Error(w, "SAML 登出请求无效，请核对 SP 签名证书和登出回调地址", 400)
		return
	}
	response := req.MakeLogoutResponse(saml.StatusSuccess)
	dest, err := url.Parse(response.Destination)
	if err != nil || dest.Scheme != "https" || dest.Host == "" || dest.User != nil || req.Request.NameID == nil {
		http.Error(w, "SP 登出回调或用户标识无效", 400)
		return
	}
	if err := p.state.put(r.Context(), "saml-replay", digest("logout\x00"+c.ID+"\x00"+req.Request.ID), true, req.Request.IssueInstant.Add(saml.MaxIssueDelay)); err != nil {
		http.Error(w, "登出请求已使用或状态不可用", 400)
		return
	}
	target := newSAMLSessionLink(idp.MetadataURL.String(), req.ServiceProviderMetadata.EntityID, req.Request.NameID.Value, "", [32]byte{})
	indexes := make([]string, 0)
	for _, index := range req.Request.AllSessionIndexes() {
		indexes = append(indexes, index.Value)
	}
	matched, partial, err := p.state.endSAMLSessions(r.Context(), target, indexes)
	if err != nil {
		http.Error(w, "应用会话暂时不可用", 503)
		return
	}
	if !matched {
		response.Status.StatusCode = saml.StatusCode{Value: saml.StatusRequester, StatusCode: &saml.StatusCode{Value: saml.StatusUnknownPrincipal}}
	} else if partial {
		response.Status.StatusCode.StatusCode = &saml.StatusCode{Value: saml.StatusPartialLogout}
	}
	idp.ResponseFormTemplate = samlForm
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; form-action https://"+dest.Host+"; base-uri 'none'; frame-ancestors 'none'")
	if err := req.WriteLogoutResponse(w, response); err != nil {
		http.Error(w, "无法签发登出响应", 500)
	}
}
