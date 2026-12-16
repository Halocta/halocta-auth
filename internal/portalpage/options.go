package portalpage

import "halocta/internal/model"

type FlowOption struct {
	Key, Label, Hint, Icon string
	Open                   bool
	Form                   View
}

// Render one choice per enabled flow with native details elements. Each form
// has isolated fields and remains usable inside script-free captive browsers.
func (v View) Options() []FlowOption {
	if v.Scan || v.Controller != nil || v.State == "local-login" {
		return nil
	}
	options := map[string]FlowOption{}
	add := func(enabled bool, key, label, hint string, selected bool) {
		if !enabled {
			return
		}
		if value := v.FlowLabels[key]; value != "" {
			label = value
		}
		f := v
		f.Apply, f.SelfRegister, f.GuestPass, f.BYOD = v.Apply && key == "guest", v.SelfRegister && key == "guest", v.GuestPass && key == "pass", v.BYOD && key == "byod"
		if key != "signup" {
			f.SignupMinutes = 0
		}
		f.Password, f.Email = v.Password && key == "password", v.Email && key == "email"
		if key != "enterprise" {
			f.Teams, f.WeCom, f.WeChat, f.WeComLogin, f.External, f.QR = false, false, false, false, false, false
		} else if v.Apply {
			f.QR, f.External = false, false
		}
		icon := v.FlowIcons[key]
		if icon == "" {
			switch key {
			case "byod":
				icon = "phone"
			case "email":
				icon = "mail"
			case "password", "pass":
				icon = "lock"
			case "signup":
				icon = "user-plus"
			default:
				icon = "person"
			}
		}
		options[key] = FlowOption{key, label, hint, icon, selected || (v.Method == "" && v.DefaultFlow == key), f}
	}
	guestHint := "自助登记，无需等待审批"
	if v.Apply {
		guestHint = "由接待员工核对并审批"
	}
	passHint := "使用接待人发放的账号和密码"
	if v.SponsoredPass {
		passHint = "验证账号后等待员工审批"
	}
	add(v.Apply || v.SelfRegister, "guest", "访客接入", guestHint, v.Method == "self-register")
	add(v.GuestPass, "pass", "预发访客账号", passHint, v.Method == "guest-pass")
	add(v.BYOD, "byod", "员工自带设备 · BYOD", "用员工账号登记本人的设备", v.Method == "byod")
	add(v.SignupMinutes > 0, "signup", "自助注册", "创建或使用临时访客账号", v.Method == "signup" || v.Method == "signup-login")
	add(v.Password, "password", "使用站点账号登录", "使用已有的用户名和密码", v.Method == "password")
	add(v.Email, "email", "邮箱验证", "接收邮件验证码", v.Method == "email")
	add(v.Teams || v.WeCom || v.WeChat || v.WeComLogin || (!v.Apply && (v.QR || v.External)), "enterprise", "扫码与企业接入", "使用已开通的企业或扫码服务", false)
	if len(options) == 1 {
		for key, option := range options {
			if v.FlowIcons[key] == "" && v.FlowLabels[key] == "" {
				return nil
			}
			option.Open = true
			return []FlowOption{option}
		}
	}
	out := make([]FlowOption, 0, len(options))
	order := append([]string{}, v.FlowOrder...)
	for _, k := range append(order, "guest", "pass", "byod", "signup", "password", "email", "enterprise") {
		if opt, ok := options[k]; ok {
			out = append(out, opt)
			delete(options, k)
		}
	}
	return out
}

type VisitorField struct {
	model.PortalField
	Required bool
	Value    string
}

func (v View) NameVisible() bool {
	return v.RegistrationFields.Mode("name", "self-register") != "hidden"
}

func (v View) Fields(method string) []VisitorField {
	settings := v.RegistrationFields
	if method == "signup" {
		settings = v.SignupFields
	}
	var fields []VisitorField
	for _, f := range model.PortalFields() {
		mode := settings.Mode(f.Key, method)
		if mode == "hidden" {
			continue
		}
		var val string
		if v.Method == method {
			val = v.Registration[f.Key]
		}
		fields = append(fields, VisitorField{f, mode == "required", val})
	}
	return fields
}
