package model

import (
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// PortalSponsor binds an imported AD account to its directory and object SID.
// Login names can change or be reassigned to another account.
type PortalSponsor struct {
	Source    string `json:"source"`
	Principal string `json:"principal"`
}

// PortalSettings contain the network-wide access rules.
type PortalSettings struct {
	// Derived from this site's portal settings, never accepted from a client.
	sponsorGuestGroups      map[string]bool
	Recipients              []PortalRecipient             `json:"-"`
	DeviceAccess            map[string]PortalDeviceAccess `json:"device_access,omitempty"`
	SponsorNotification     string                        `json:"sponsor_notification,omitempty"`
	RegistrationDeviceLimit int                           `json:"registration_device_limit,omitempty"`
	SignupDeviceLimit       int                           `json:"signup_device_limit,omitempty"`
	// AppScope is an immutable, store-assigned identifier. The default portal
	// keeps its original per-site application records.
	AppScope                string              `json:"app_scope,omitempty"`
	RegistrationDomains     []string            `json:"registration_domains,omitempty"`
	RegistrationCodeMinutes int                 `json:"registration_code_minutes,omitempty"`
	SignupCodeMinutes       int                 `json:"signup_code_minutes,omitempty"`
	RegistrationFields      PortalFieldSettings `json:"registration_fields,omitempty"`
	SignupFields            PortalFieldSettings `json:"signup_fields,omitempty"`
	Description             string              `json:"description,omitempty"`
	Disabled                bool                `json:"disabled,omitempty"`
	SourceNetworks          []string            `json:"source_networks,omitempty"`
	RedirectAfter           string              `json:"redirect_after,omitempty"`
	RateLimit               int                 `json:"rate_limit,omitempty"`
	Honeypot                bool                `json:"honeypot,omitempty"`
	BlockedDomains          []string            `json:"blocked_domains,omitempty"`
	Terms                   string              `json:"terms,omitempty"`
	FlowOrder               []string            `json:"flow_order,omitempty"`
	FlowLabels              map[string]string   `json:"flow_labels,omitempty"`
	FlowIcons               PortalFlowIcons     `json:"flow_icons,omitempty"`
	DefaultFlow             string              `json:"default_flow,omitempty"`
	PortalLimit             int                 `json:"portal_limit,omitempty"`
	AccessUntil             *time.Time          `json:"access_until,omitempty"`
	SignupMinutes           int                 `json:"signup_minutes,omitempty"`
	Appearance              *PortalPage         `json:"appearance,omitempty"`
	PortalName              string              `json:"portal_name,omitempty"`
	PortalPath              string              `json:"portal_path,omitempty"`
	PortalOrigin            string              `json:"portal_origin,omitempty"`
	PortalDevices           []string            `json:"portal_devices,omitempty"`
	PortalSSID              string              `json:"portal_ssid,omitempty"`
	AccessPolicy            string              `json:"access_policy,omitempty"`
	Portals                 []PortalSettings    `json:"portals,omitempty"`
	Enabled                 bool                `json:"enabled"`
	DeviceGroup             string              `json:"device_group"`
	RedirectACL             string              `json:"redirect_acl"`
	PreauthACL              string              `json:"preauth_acl"`
	GatewayEnabled          bool                `json:"gateway_enabled,omitempty"`
	GatewayGroup            string              `json:"gateway_group,omitempty"`
	GatewayDevices          []string            `json:"gateway_devices,omitempty"` // Device names take precedence over GatewayGroup.
	ExternalApproval        bool                `json:"external_approval,omitempty"`
	Password                bool                `json:"password"`
	LoginGroups             []string            `json:"login_groups,omitempty"`
	GuestPass               bool                `json:"guest_pass,omitempty"`
	// A sponsored pass is a separate mode. A node that only knows about
	// direct guest passes must never turn on direct login for these accounts.
	SponsoredPass     bool            `json:"sponsored_pass,omitempty"`
	GuestRegistration string          `json:"guest_registration,omitempty"` // off, self, approval. Empty preserves legacy sponsor settings.
	GuestMinutes      int             `json:"guest_minutes,omitempty"`
	BYODGroup         string          `json:"byod_group,omitempty"` // employee membership required for personal devices
	BYODMinutes       int             `json:"byod_minutes,omitempty"`
	WeChat            bool            `json:"wechat,omitempty"`
	WeComLogin        bool            `json:"wecom_login,omitempty"`
	SponsorGroup      string          `json:"sponsor_group,omitempty"`
	SponsorUsers      []string        `json:"sponsor_users,omitempty"` // Exact local usernames, never admin or directory identities.
	SponsorDirectory  []PortalSponsor `json:"sponsor_directory,omitempty"`
	EmailDomains      []string        `json:"email_domains,omitempty"`
	WeCom             bool            `json:"wecom"`
	Teams             bool            `json:"teams"`
	GuestGroup        string          `json:"guest_group,omitempty"`
}

var portalACL = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
var portalDomain = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)

func (p PortalSettings) HasSponsors() bool {
	return p.SponsorGroup != "" || len(p.SponsorUsers) > 0 || len(p.SponsorDirectory) > 0
}

func (p PortalSettings) AcceptsGuestPasses() bool { return p.GuestPass || p.SponsoredPass }

func (p PortalSettings) AllowsGuestApplication() bool {
	return p.HasSponsors() && (p.GuestRegistration == "approval" || (p.GuestRegistration == "" && !p.SponsoredPass))
}

func sponsorGroupName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func (p PortalSettings) guestGroups() map[string]bool {
	if p.sponsorGuestGroups != nil {
		return p.sponsorGuestGroups
	}
	guests := map[string]bool{"guest": true}
	guests[sponsorGroupName(p.GuestGroup)] = true
	for _, profile := range p.Portals {
		guests[sponsorGroupName(profile.GuestGroup)] = true
	}
	delete(guests, "")
	return guests
}

// WithSponsorScope preserves the site's guest exclusions when an individual
// portal is selected for a notification, a login or an existing grant.
func (p PortalSettings) WithSponsorScope() PortalSettings {
	p.sponsorGuestGroups = p.guestGroups()
	p.Portals = slices.Clone(p.Portals)
	for i := range p.Portals {
		p.Portals[i].sponsorGuestGroups = p.sponsorGuestGroups
	}
	return p
}

// HasGuestGroup excludes the standard Guest group and every configured
// visitor group, even for employees who also hold an approval role.
func (p PortalSettings) HasGuestGroup(groups []string) bool {
	guests := p.guestGroups()
	return slices.ContainsFunc(groups, func(name string) bool { return guests[sponsorGroupName(name)] })
}

// AllowsSponsor expects an authenticated, active employee. Directory groups
// can grant access independently of an individual directory grant.
func (p PortalSettings) AllowsSponsor(username string, groups []string, source string, principal ...string) bool {
	if username == "" || source == "" || p.HasGuestGroup(groups) {
		return false
	}
	if p.SponsorGroup != "" && slices.Contains(groups, p.SponsorGroup) {
		return true
	}
	if source == "local" {
		return slices.Contains(p.SponsorUsers, username)
	}
	return len(principal) == 1 && principal[0] != "" &&
		slices.Contains(p.SponsorDirectory, PortalSponsor{Source: source, Principal: principal[0]})
}

// Match the canonical decimal representation returned by the AD authenticator.
func validSponsorSID(raw string) bool {
	if len(raw) > 184 || !strings.HasPrefix(raw, "S-1-") {
		return false
	}
	parts := strings.Split(raw[4:], "-")
	if len(parts) < 2 || len(parts) > 16 {
		return false
	}
	for i, part := range parts {
		bits := 32
		if i == 0 {
			bits = 48
		}
		n, err := strconv.ParseUint(part, 10, bits)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
	}
	return true
}

const MaxPortalFlowMinutes = 30 * 24 * 60

// An expired portal remains a valid network assignment. Falling back to a
// less restrictive default portal would bypass the end of the event.
func (p PortalSettings) OpenAt(now time.Time) bool {
	return !p.Disabled && (p.AccessUntil == nil || now.Before(*p.AccessUntil))
}

// ValidateFlowInputs also applies to previews, which do not carry a complete
// network configuration. A zero duration keeps the original per-flow default.
func (p PortalSettings) ValidateFlowInputs() error {
	if p.AccessUntil != nil {
		if _, err := p.AccessUntil.MarshalJSON(); err != nil {
			return errors.New("请填写包含有效时区的门户截止时间")
		}
	}
	if p.GuestMinutes < 0 || p.GuestMinutes > MaxPortalFlowMinutes ||
		p.SignupMinutes < 0 || p.SignupMinutes > MaxPortalFlowMinutes ||
		p.BYODMinutes < 0 || p.BYODMinutes > MaxPortalFlowMinutes {
		return errors.New("访客登记、自注册和 BYOD 时长不能超过 43200 分钟（30 天）")
	}
	seen := make(map[string]bool, len(p.LoginGroups))
	for _, group := range p.LoginGroups {
		if group == "" || strings.TrimSpace(group) != group || len(group) > 256 ||
			strings.IndexFunc(group, unicode.IsControl) >= 0 || seen[group] {
			return errors.New("登录用户组无效或重复")
		}
		seen[group] = true
	}
	return nil
}

func (p PortalSettings) validateMethods() error {
	if err := p.ValidateDeviceAccess(); err != nil {
		return err
	}
	if p.SponsorNotification != "" && (p.SponsorNotification != "email" || !p.AllowsGuestApplication() || len(p.SponsorUsers)+len(p.SponsorDirectory) == 0) {
		return errors.New("访客登记启用邮件通知需指定审批员工并开启员工审批")
	}
	if err := p.ValidateFlowInputs(); err != nil {
		return err
	}
	for _, domain := range p.RegistrationDomains {
		if !portalDomain.MatchString(domain) {
			return errors.New("请检查登记和注册允许的邮箱域名")
		}
	}
	if p.RegistrationDeviceLimit < 0 || p.RegistrationDeviceLimit > 32 || p.SignupDeviceLimit < 0 || p.SignupDeviceLimit > 32 {
		return errors.New("每位访客的同时接入设备数范围为 1 至 32，0 表示不限制")
	}
	if p.RegistrationDeviceLimit > 0 && p.RegistrationCodeMinutes == 0 {
		return errors.New("限制登记设备数时需要验证邮箱")
	}
	if p.RegistrationCodeMinutes < 0 || p.RegistrationCodeMinutes > 5 || p.SignupCodeMinutes < 0 || p.SignupCodeMinutes > 5 {
		return errors.New("邮箱验证码有效期为 1 至 5 分钟")
	}
	if (p.RegistrationCodeMinutes > 0 && p.RegistrationFields["email"] != "required") || (p.SignupCodeMinutes > 0 && p.SignupFields["email"] != "required") {
		return errors.New("启用邮箱验证码时须将邮箱设为必填")
	}
	if err := p.RegistrationFields.Validate(); err != nil {
		return err
	}
	if err := p.SignupFields.Validate(); err != nil {
		return err
	}
	switch p.GuestRegistration {
	case "", "approval", "self", "off":
	default:
		return errors.New("请选择有效的访客登记方式")
	}
	if p.GuestPass && p.SponsoredPass {
		return errors.New("预发访客账号只能选择一种接入方式")
	}
	if (p.GuestRegistration == "approval" || p.SponsoredPass) && !p.HasSponsors() {
		return errors.New("请为需要审批的接入方式指定审批员工或审批组")
	}
	if p.HasSponsors() && !p.AllowsGuestApplication() && !p.SponsoredPass {
		return errors.New("关闭员工审批时请一并移除审批人")
	}
	if p.BYODGroup != "" || p.BYODMinutes != 0 {
		if p.BYODGroup == "" || strings.TrimSpace(p.BYODGroup) != p.BYODGroup || len(p.BYODGroup) > 256 ||
			strings.IndexFunc(p.BYODGroup, unicode.IsControl) >= 0 || p.BYODGroup == p.GuestGroup {
			return errors.New("请为 BYOD 选择与访客授权组不同的员工组")
		}
		if p.BYODMinutes < 1 {
			return errors.New("BYOD 登记时长须为 1 至 43200 分钟")
		}
	}
	if len(p.SponsorUsers)+len(p.SponsorDirectory) > 100 {
		return errors.New("最多可指定 100 名员工审批访客申请")
	}
	seen := make(map[string]bool, len(p.SponsorUsers))
	for _, name := range p.SponsorUsers {
		if !ValidLocalUsername(name) || seen[name] {
			return errors.New("审批员工须为有效的本地用户名，不能留空或重复")
		}
		seen[name] = true
	}
	directory := make(map[PortalSponsor]bool, len(p.SponsorDirectory))
	for _, employee := range p.SponsorDirectory {
		source := employee.Source
		if source == "" || source == "local" || len(source) > 512 || strings.TrimSpace(source) != source ||
			strings.IndexFunc(source, unicode.IsControl) >= 0 || !validSponsorSID(employee.Principal) || directory[employee] {
			return errors.New("AD 审批员工须有有效的目录源和 SID，不能留空或重复")
		}
		directory[employee] = true
	}
	if !p.Enabled && !p.GatewayEnabled {
		return nil
	}
	if p.Enabled && (strings.TrimSpace(p.DeviceGroup) == "" || !portalACL.MatchString(p.RedirectACL) || !portalACL.MatchString(p.PreauthACL)) {
		return errors.New("请指定设备组、重定向 ACL 和认证前访问 ACL")
	}
	if p.GatewayEnabled {
		if len(p.GatewayDevices) == 0 && strings.TrimSpace(p.GatewayGroup) == "" {
			return errors.New("请选择访客网关设备或设备组")
		}
		selected := make(map[string]bool, len(p.GatewayDevices))
		for _, name := range p.GatewayDevices {
			if strings.TrimSpace(name) == "" || selected[name] {
				return errors.New("访客网关设备名称不能为空或重复")
			}
			selected[name] = true
		}
	}
	if p.SponsorGroup != "" && strings.TrimSpace(p.SponsorGroup) == "" {
		return errors.New("请选择有效的员工审批组")
	}
	guest := p.SignupMinutes > 0 || p.GuestRegistration == "self" || p.AcceptsGuestPasses() || p.WeChat || p.WeComLogin || p.HasSponsors() || len(p.EmailDomains) > 0 || p.Teams || p.WeCom
	external := p.GatewayEnabled && p.ExternalApproval
	if !p.Password && p.BYODGroup == "" && !guest && (p.Enabled || !external) {
		return errors.New("请至少启用一种认证方式")
	}
	if (guest || external) && strings.TrimSpace(p.GuestGroup) == "" {
		return errors.New("请为访客身份指定策略用户组")
	}
	for _, domain := range p.EmailDomains {
		if !portalDomain.MatchString(domain) {
			return errors.New("无效的邮箱域名")
		}
	}
	return nil
}

var portalAppScope = regexp.MustCompile(`^[0-9a-f]{32}$`)

func ValidPortalAppScope(scope string) bool { return portalAppScope.MatchString(scope) }

func PortalAppKey(scope, provider string) string {
	if scope == "" {
		return provider
	}
	return scope + ":" + provider
}

// PortalApp identifies one provider for a portal at a particular site.
type PortalApp struct {
	Organization string `json:"organization"`
	ClientID     string `json:"client_id"`
	Secret       string `json:"secret"`
}

var appGUID = regexp.MustCompile(`(?i)^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$`)
var agentID = regexp.MustCompile(`^[0-9]+$`)
var weChatAppID = regexp.MustCompile(`^wx[0-9a-f]{16}$`)

func (a PortalApp) ValidIDs(provider string) bool {
	switch provider {
	case "wechat":
		return a.Organization == "" && weChatAppID.MatchString(a.ClientID)
	case "teams":
		return appGUID.MatchString(a.Organization) && appGUID.MatchString(a.ClientID)
	case "wecom":
		return len(a.Organization) > 0 && len(a.Organization) <= 128 && !strings.ContainsAny(a.Organization, " \r\n\t") && len(a.ClientID) <= 32 && agentID.MatchString(a.ClientID)
	}
	return false
}

// AllowsGateway is used both at deployment and on each gateway request.
func (p PortalSettings) AllowsGateway(d Device) bool {
	if !p.GatewayEnabled {
		return false
	}
	if len(p.GatewayDevices) > 0 {
		return slices.Contains(p.GatewayDevices, d.Name)
	}
	return p.GatewayGroup != "" && slices.Contains(d.Groups, p.GatewayGroup)
}
