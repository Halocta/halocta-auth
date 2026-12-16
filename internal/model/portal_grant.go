package model

import (
	"errors"
	"strings"
	"time"
	"unicode"
)

// PortalDeviceAccess is opt-in, per workflow. RememberMinutes is the window
// for starting another session. It never extends the authorization.
type PortalDeviceAccess struct {
	EndpointGroup   string `json:"endpoint_group"`
	Minutes         int    `json:"minutes"`
	RememberMinutes int    `json:"remember_minutes"`
}

func (p PortalSettings) ValidateDeviceAccess() error {
	for flow, grant := range p.DeviceAccess {
		enabled := false
		switch flow {
		case "registration":
			enabled = p.GuestRegistration == "self" || p.AllowsGuestApplication()
		case "password":
			enabled = p.Password
			if grant.RememberMinutes > 0 && len(p.LoginGroups) == 0 {
				return errors.New("账号登录启用免登前，请指定允许登录的本地用户组")
			}
		case "signup":
			enabled = p.SignupMinutes > 0
			if grant.RememberMinutes != 0 {
				return errors.New("临时自注册账号不支持跨会话免登")
			}
		case "byod":
			enabled = p.BYODGroup != "" && p.BYODMinutes > 0
		}
		if !enabled {
			return errors.New("只能为已启用的门户入口设置终端授权")
		}
		if grant.EndpointGroup == "" || strings.TrimSpace(grant.EndpointGroup) != grant.EndpointGroup || len(grant.EndpointGroup) > 256 || strings.IndexFunc(grant.EndpointGroup, unicode.IsControl) >= 0 {
			return errors.New("请选择有效的终端组")
		}
		if grant.Minutes < 1 || grant.Minutes > MaxPortalFlowMinutes || grant.RememberMinutes < 0 || grant.RememberMinutes > grant.Minutes {
			return errors.New("终端授权时长须在 1 分钟至 30 天之间，免登不能超过授权时长")
		}
	}
	return nil
}

// Grant requests travel only over the authenticated site channel. The service
// derives site and node from the agent. No browser token, password, OTP,
// registration form or reusable credential is part of a grant.
type PortalGrant struct {
	ID              string     `json:"id"`
	Portal          string     `json:"portal"`
	Network         string     `json:"network,omitempty"`
	MAC             string     `json:"mac"`
	Flow            string     `json:"flow,omitempty"`
	Method          string     `json:"method,omitempty"`
	Actor           string     `json:"actor,omitempty"`
	Subject         string     `json:"subject,omitempty"`
	Source          string     `json:"source,omitempty"`
	SponsorSID      string     `json:"sponsor_sid,omitempty"`
	EndpointGroup   string     `json:"endpoint_group,omitempty"`
	Owner           string     `json:"owner,omitempty"`
	Policy          string     `json:"policy,omitempty"`
	State           string     `json:"state,omitempty"`
	Version         int64      `json:"version,omitempty"`
	DeviceLimit     int        `json:"device_limit,omitempty"`
	Minutes         int        `json:"minutes,omitempty"`
	RememberMinutes int        `json:"remember_minutes,omitempty"`
	LimitUntil      *time.Time `json:"limit_until,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	RememberUntil   time.Time  `json:"remember_until"`
}

type PortalGrantRequest struct {
	Action string      `json:"action"`
	Grant  PortalGrant `json:"grant"`
}

type PortalGrantResult struct {
	Allowed bool         `json:"allowed"`
	Grant   *PortalGrant `json:"grant,omitempty"`
	Reason  string       `json:"reason,omitempty"`
}
