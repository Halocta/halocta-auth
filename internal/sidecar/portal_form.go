package sidecar

import (
	"net/http"
	"time"

	"halocta/internal/model"
)

type portalFormRate struct {
	until time.Time
	count int
}

// The API gateway verifies a client IP; CWA supplies a station MAC. Do not
// count the ingress proxy or trust forwarding headers sent by a browser.
func (p *Portal) takeRegistration(s portalSession, limit int) bool {
	if limit == 0 {
		return true
	}
	client := s.clientIP
	if client == "" {
		client = s.key.mac
	}
	key := s.portalPath + "\x00" + client
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	if p.formRates == nil {
		p.formRates = map[string]portalFormRate{}
	}
	b := p.formRates[key]
	if !now.Before(b.until) {
		if len(p.formRates) >= 16384 {
			for id, bucket := range p.formRates {
				if !now.Before(bucket.until) {
					delete(p.formRates, id)
				}
			}
			if len(p.formRates) >= 16384 {
				return false
			}
		}
		b = portalFormRate{until: now.Add(time.Hour)}
	}
	if b.count >= limit {
		return false
	}
	b.count++
	p.formRates[key] = b
	return true
}

func (p *Portal) checkForm(w http.ResponseWriter, r *http.Request, s portalSession, settings *model.PortalSettings) bool {
	if settings == nil || !settings.OpenAt(time.Now()) || s.token != r.PathValue("ticket") {
		p.portalError(w, 403, "此接入申请不可用。")
		return false
	}
	if (settings.Honeypot && r.PostForm.Get("contact_website") != "") || (settings.Terms != "" && r.PostForm.Get("accept_terms") != "yes") {
		p.portalError(w, 400, "请返回登录页，核对登记信息并同意使用条款。")
		return false
	}
	if !p.takeRegistration(s, settings.RateLimit) {
		p.portalError(w, 429, "提交次数已达上限，请稍后重试或联系管理员。")
		return false
	}
	return true
}
