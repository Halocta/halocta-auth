package adminapi

import (
	"bytes"
	"net/http"
	"time"

	"halocta/internal/model"
	"halocta/internal/portalpage"
)

func (s *Server) handlePortalPagePreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Page    model.PortalPage `json:"page"`
		State   string           `json:"state"`
		Methods struct {
			RegistrationCodeMinutes                                       int                       `json:"registration_code_minutes"`
			SignupCodeMinutes                                             int                       `json:"signup_code_minutes"`
			RegistrationFields                                            model.PortalFieldSettings `json:"registration_fields"`
			SignupFields                                                  model.PortalFieldSettings `json:"signup_fields"`
			FlowOrder                                                     []string                  `json:"flow_order"`
			FlowLabels                                                    map[string]string         `json:"flow_labels"`
			FlowIcons                                                     model.PortalFlowIcons     `json:"flow_icons"`
			DefaultFlow                                                   string                    `json:"default_flow"`
			Terms                                                         string                    `json:"terms"`
			Honeypot                                                      bool                      `json:"honeypot"`
			Password, Email, QR, Sponsor, WeCom, Teams, Gateway, External bool
			LoginGroups                                                   []string   `json:"login_groups"`
			AccessUntil                                                   *time.Time `json:"access_until"`
			GuestMinutes                                                  int        `json:"guest_minutes"`
			SignupMinutes                                                 int        `json:"signup_minutes"`
			GuestPass                                                     bool       `json:"guest_pass"`
			SelfRegister                                                  bool       `json:"self_register"`
			SponsoredPass                                                 bool       `json:"sponsored_pass"`
			BYODMinutes                                                   int        `json:"byod_minutes"`
			WeChat                                                        bool       `json:"wechat"`
			WeComLogin                                                    bool       `json:"wecom_login"`
		} `json:"methods"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid preview")
		return
	}
	if err := req.Page.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	inputs := model.PortalSettings{
		LoginGroups: req.Methods.LoginGroups, AccessUntil: req.Methods.AccessUntil,
		GuestMinutes: req.Methods.GuestMinutes, SignupMinutes: req.Methods.SignupMinutes, BYODMinutes: req.Methods.BYODMinutes,
	}
	if err := inputs.ValidateFlowInputs(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Methods.RegistrationFields.Validate() != nil || req.Methods.SignupFields.Validate() != nil {
		writeErr(w, 400, "invalid registration fields")
		return
	}
	if err := req.Methods.FlowIcons.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	view := portalpage.View{Preview: true,
		RegistrationCodeMinutes: req.Methods.RegistrationCodeMinutes, SignupCodeMinutes: req.Methods.SignupCodeMinutes, FlowIcons: req.Methods.FlowIcons,
		RegistrationFields: req.Methods.RegistrationFields, SignupFields: req.Methods.SignupFields,
		FlowLabels: req.Methods.FlowLabels, FlowOrder: req.Methods.FlowOrder, DefaultFlow: req.Methods.DefaultFlow,
		Terms: req.Methods.Terms, Honeypot: req.Methods.Honeypot, State: req.State, Device: "Guest-WiFi", MAC: "02:00:00:00:00:01",
		SignupMinutes: req.Methods.SignupMinutes, SelfRegister: req.Methods.SelfRegister, BYOD: req.Methods.BYODMinutes > 0, BYODMinutes: req.Methods.BYODMinutes,
		GuestPass: req.Methods.GuestPass || req.Methods.SponsoredPass, SponsoredPass: req.Methods.SponsoredPass,
		WeChat: req.Methods.WeChat, WeComLogin: req.Methods.WeComLogin,
		Apply: req.Methods.Sponsor, Password: req.Methods.Password, Email: req.Methods.Email, QR: req.Methods.QR, WeCom: req.Methods.WeCom && !req.Methods.Gateway,
		Teams: req.Methods.Teams && !req.Methods.Gateway, Gateway: req.Methods.Gateway, External: req.Methods.Gateway && req.Methods.External}
	switch req.State {
	case "pending":
		view.Approval = view.Apply && !view.HasDirectLogin()
	case "reauth", "granted":
	case "scan":
		view.State, view.Scan, view.Sponsor = "pending", true, req.Methods.Sponsor || req.Methods.SponsoredPass
		view.Applicant = "访客"
		if view.RegistrationFields.Mode("name", "request-sponsor") != "hidden" {
			view.Applicant = "访客示例"
		}
		if view.RegistrationFields.Mode("purpose", "request-sponsor") != "hidden" {
			view.Purpose = "参加会议"
		}
		if req.Methods.SponsoredPass && !req.Methods.Sponsor {
			view.VerifiedPass, view.Applicant, view.Purpose = true, "guest-example", ""
		}
		view.Password, view.Email, view.QR, view.Apply = false, false, false, false
		view.GuestPass, view.WeChat, view.WeComLogin = false, false, false
		view.SelfRegister, view.BYOD, view.SponsoredPass = false, false, false
		view.SignupMinutes = 0
		view.Teams, view.WeCom = req.Methods.Teams, req.Methods.Gateway && req.Methods.WeCom
	case "approval":
		view.State, view.Approval = "pending", true
		if view.SponsoredPass && !view.Apply {
			view.Submitted, view.Apply, view.QR = true, true, true
		}
	case "email-code":
		view.State, view.Method, view.Email, view.CodeSent, view.Notice = "pending", "email", true, true, true
		view.EmailAddress, view.Message = "guest@example.com", "验证码已发送，请查看企业邮箱。"
	case "confirm":
		view.State, view.Confirm, view.Actor = "pending", "preview", "employee@example.com"
	case "invalid":
		view.State, view.Message = "pending", "身份验证失败，请检查输入或选择其他认证方式。"
	case "expired":
		view.Device, view.MAC = "", ""
	default:
		writeErr(w, 400, "unknown preview state")
		return
	}
	var html bytes.Buffer
	err := portalpage.Render(&html, req.Page, view)
	if err != nil {
		writeErr(w, 500, "preview failed")
		return
	}
	writeJSON(w, 200, map[string]string{"html": html.String()})
}
