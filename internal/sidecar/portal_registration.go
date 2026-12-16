package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"

	"halocta/internal/model"
	"halocta/internal/portalpage"
)

var portalPhone = regexp.MustCompile(`^\+?[0-9 ()-]+$`)

// Values are self-reported, never credentials or policy inputs. Read only the
// POST body. Returning valid fields on a retry keeps the other forms empty.
func registration(form url.Values, settings *model.PortalSettings, method string) (map[string]string, string) {
	if settings == nil {
		return nil, "门户设置已变更，请重新申请。"
	}
	rules := settings.RegistrationFields
	if method == "signup" {
		rules = settings.SignupFields
	}
	values := make(map[string]string)
	var message string
	for _, field := range model.PortalFields() {
		mode := rules.Mode(field.Key, method)
		raw := form.Get(field.Input)
		if len(form[field.Input]) > 1 || (mode == "hidden" && raw != "") {
			return nil, "访客字段与当前门户设置不符，请刷新后重试。"
		}
		if mode == "hidden" {
			continue
		}
		val := strings.TrimSpace(raw)
		if !validPortalText(raw, field.Max) {
			if message == "" {
				message = fmt.Sprintf("%s最多 %d 个字符，请勿换行。", field.Label, field.Max)
			}
			continue
		}
		if val == "" {
			if mode == "required" && message == "" && (field.Key == "email" || form.Get("method") != "send-"+method) {
				message = "请填写" + field.Label + "。"
			}
			continue
		}
		values[field.Key] = val
		if message != "" {
			continue
		}
		switch field.Key {
		case "phone":
			digits := strings.Map(func(c rune) rune {
				if c >= '0' && c <= '9' {
					return c
				}
				return -1
			}, val)
			if !portalPhone.MatchString(val) || len(digits) < 5 || len(digits) > 15 {
				message = "请填写有效的联系电话，可包含国际区号。"
			}
		case "email":
			addr, err := mail.ParseAddress(val)
			_, domain, _ := strings.Cut(val, "@")
			if err != nil || addr.Address != val || strings.Count(val, "@") != 1 || strings.ContainsAny(val, " []") {
				message = "请填写有效的邮箱地址。"
				continue
			}
			allowed := len(settings.RegistrationDomains) == 0
			for _, d := range settings.RegistrationDomains {
				if strings.EqualFold(domain, d) {
					allowed = true
					break
				}
			}
			if !allowed {
				message = "该邮箱域不允许登记，请更换邮箱。"
			}
			for _, blocked := range settings.BlockedDomains {
				if strings.EqualFold(domain, blocked) {
					message = "该邮箱域不允许登记，请更换邮箱。"
					break
				}
			}
		}
	}
	return values, message
}

func visitorName(values map[string]string) string {
	if name := values["name"]; name != "" {
		return name
	}
	return "访客"
}

func (p *Portal) collectRegistration(w http.ResponseWriter, r *http.Request, s *portalSession, method string) bool {
	settings := s.settings(p.deps.Snap.Get())
	fields, msg := registration(r.PostForm, settings, method)
	send := r.PostForm.Get("method") == "send-"+method
	view := portalpage.View{Method: method, Approval: method == "request-sponsor", Username: strings.TrimSpace(r.PostForm.Get("username")), Registration: fields}
	if msg == "" {
		ttl := settings.RegistrationCodeMinutes
		if method == "signup" {
			ttl = settings.SignupCodeMinutes
		}
		switch {
		case ttl == 0 && send:
			msg = "此表单未启用邮箱验证。"
		case ttl > 0:
			if p.cfg.SMTPHost == "" {
				msg = "本站点尚未配置邮件服务，请联系管理员。"
			} else if _, err := p.challenge(*s, fields["email"], r.PostForm.Get("contact_code"), send, method, ttl); err != nil {
				msg = err.Error()
			} else if send {
				msg = "验证码已发送，请在本次申请有效期内输入。"
				view.Notice = true
			} else {
				s.contactVerified = true
			}
		}
	}
	if msg != "" {
		view.Message = msg
		p.render(w, s.token, *s, view)
		return false
	}
	s.registration = fields
	return true
}

// Called under p.mu immediately before either gateway or CWA authorization.
// A pending or expired request doesn't occupy a slot. Reserve the slot at
// reauth so concurrent approvals on different terminals cannot both win.
func (p *Portal) bindRegistrationLocked(live *portalSession, s portalSession) error {
	settings := s.settings(p.deps.Snap.Get())
	if settings == nil {
		return portalDenial{"registration changed", "门户设置已变更，请重新申请。"}
	}
	id, limit, err := s.registrationOwner(settings)
	if err != nil {
		return err
	}
	live.deviceOwner = [32]byte{}
	if limit == 0 {
		return nil
	}
	active := map[string]bool{s.key.mac: true}
	now := time.Now()
	for _, old := range p.sessions {
		if old.deviceOwner == id && old.version == s.version && old.portalPath == s.portalPath && old.deadlineRevision == s.deadlineRevision &&
			(old.state == "reauth" || old.state == "granted") && now.Before(old.expires) {
			active[old.key.mac] = true
			if len(active) > limit {
				return portalDenial{"portal device limit", "已达到此门户的同时接入设备上限，请在其他设备下线后重试。"}
			}
		}
	}
	live.deviceOwner = id
	return nil
}

// The coordinator has already checked the identity and owner quota when a
// device reconnects. Do not retain or reconstruct the visitor's form.
func (s portalSession) registrationOwner(settings *model.PortalSettings) ([32]byte, int, error) {
	if s.deviceGrant.State == "active" {
		var id [32]byte
		if s.deviceGrant.DeviceLimit > 0 {
			if len(s.deviceGrant.Owner) != hex.EncodedLen(len(id)) {
				return id, 0, errPortalGrant
			}
			if _, err := hex.Decode(id[:], []byte(s.deviceGrant.Owner)); err != nil {
				return id, 0, errPortalGrant
			}
		}
		return id, s.deviceGrant.DeviceLimit, nil
	}
	var owner string
	var limit int
	switch {
	case s.method == "signup" || s.method == "signup-login":
		owner, limit = "account:"+s.actor, settings.SignupDeviceLimit
	case s.method == "self-register" || (s.method == "sponsor" && s.pass.username == "") ||
		(s.key.gateway != "" && (s.method == "wecom" || s.method == "teams") && !s.submitted.IsZero()):
		if settings.RegistrationCodeMinutes > 0 && settings.GuestRegistration != "off" && (!s.contactVerified || s.registration["email"] == "") {
			return [32]byte{}, 0, portalDenial{"registration needs verified email", "请先在访客终端完成邮箱验证。"}
		}
		owner, limit = "email:"+strings.ToLower(s.registration["email"]), settings.RegistrationDeviceLimit
	}

	return sha256.Sum256([]byte(owner)), limit, nil
}
