// Package portalpage renders the guest view used by both site sessions and the management preview.
package portalpage

import (
	_ "embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"io"

	"github.com/skip2/go-qrcode"

	"halocta/internal/brand"
	"halocta/internal/model"
)

//go:embed page.html
var source string

//go:embed classic.html
var classicSource string

var page = template.Must(template.New("portal").Parse(source))
var classic = template.Must(template.New("classic").Parse(classicSource))

type PendingRequest struct {
	VerifiedEmail                       bool
	Registration                        map[string]string
	Portal                              string
	VerifiedPass                        bool
	ID, Applicant, Purpose, Device, MAC string
	Minutes                             int
}

type View struct {
	RegistrationCodeMinutes, SignupCodeMinutes                int
	RegistrationFields, SignupFields                          model.PortalFieldSettings
	Registration                                              map[string]string
	FlowLabels                                                map[string]string
	FlowIcons                                                 model.PortalFlowIcons
	FlowOrder                                                 []string
	Terms, DefaultFlow, RedirectAfter                         string
	Honeypot                                                  bool
	SignupMinutes                                             int
	SelfRegistered, VerifiedPass                              bool
	RemainingMinutes                                          int
	ApprovalMinutes                                           int
	GrantedUntil                                              string
	SelfRegister, SponsoredPass, BYOD                         bool
	BYODMinutes                                               int
	GuestPass, WeChat, WeComLogin                             bool
	Inbox, Apply, Submitted                                   bool
	ApprovalMail, AllRequests, PortalRequests                 string
	Applicant, Purpose                                        string
	Requests                                                  []PendingRequest
	Token, State, Device, MAC, Message, Confirm, Actor        string
	Method, EmailAddress, Username                            string
	Notice, CodeSent                                          bool
	Scan, QR, Password, Sponsor, Email, Teams, WeCom, Preview bool
	Gateway, Approval, External, Requested                    bool
	Controller                                                *ControllerForm
	NetworkResult                                             *NetworkResult
	ReportedHost                                              string
}

// NetworkResult describes the verified controller session, never URL parameters.
// The caller masks Account and formats timestamps in the site's time zone.
type NetworkResult struct {
	Status, Account, StartedAt, ExpiresAt string
	RemainingSeconds                      int
	Refresh                               bool
}

func (r NetworkResult) Title() string {
	switch r.Status {
	case "success":
		return "认证成功"
	case "failed":
		return "认证失败"
	case "expired":
		return "本次连接已结束"
	case "pending":
		return "正在确认接入"
	case "unknown":
		return "未找到本次登录"
	default:
		return "暂时无法确认认证结果"
	}
}

func (r NetworkResult) RefreshSeconds() int {
	if r.Refresh {
		switch r.Status {
		case "pending":
			return 2
		case "success":
			if r.RemainingSeconds > 0 {
				return min(30, r.RemainingSeconds)
			}
			return 30
		}
	}
	return 0
}

func (r NetworkResult) Remaining() string {
	s := r.RemainingSeconds
	switch {
	case s <= 0:
		return ""
	case s < 60:
		return fmt.Sprintf("%d 秒", s)
	case s < 3600 && s%60 != 0:
		return fmt.Sprintf("%d 分 %d 秒", s/60, s%60)
	case s < 3600:
		return fmt.Sprintf("%d 分钟", s/60)
	case s%3600 < 60:
		return fmt.Sprintf("%d 小时", s/3600)
	default:
		return fmt.Sprintf("%d 小时 %d 分", s/3600, s/60%60)
	}
}

func (v View) HasDirectLogin() bool {
	return v.SignupMinutes > 0 || v.SelfRegister || v.BYOD || v.Password || v.GuestPass || v.Email || v.WeChat || v.WeComLogin || v.WeCom || v.Teams
}

// ControllerForm is only set by a configured ingress. The form is posted
// directly to the network appliance, never to the management or guest API.
type ControllerForm struct {
	Action, Host, UserField, PasswordField string
	Hidden                                 map[string]string
}

// Render takes branding already validated at snapshot or preview ingestion.
func Render(w io.Writer, branding model.PortalPage, view View) error {
	logo := branding.Logo
	if logo == "" {
		logo = brand.DataURL
	}
	layout := page
	if branding.Layout == "classic" && view.Terms == "" && !view.Honeypot && view.RedirectAfter == "" && branding.Primary == "" && branding.Background == "" && branding.Success == "" && len(view.FlowIcons) == 0 && len(view.FlowLabels) == 0 && len(view.FlowOrder) == 0 && view.SignupMinutes == 0 && !view.BYOD && !view.SelfRegister && !view.GuestPass && !view.WeChat && !view.WeComLogin && !view.Inbox && !view.Apply && !view.Sponsor && view.State != "rejected" && view.Controller == nil && !view.Gateway && !view.Approval && view.State != "expired" && view.State != "error" {
		layout = classic
	}
	var previewQR template.URL
	if view.Preview && view.Approval && view.QR {
		png, err := qrcode.Encode("Halocta Portal approval preview", qrcode.Medium, 224)
		if err != nil {
			return err
		}
		previewQR = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png))
	}
	return layout.Execute(w, struct {
		View
		Page     model.PortalPage
		Logo     template.URL
		Palette  template.CSS
		SampleQR template.URL
	}{view, branding.WithDefaults(), template.URL(logo), template.CSS(brand.ThemeCSS), previewQR})
}
