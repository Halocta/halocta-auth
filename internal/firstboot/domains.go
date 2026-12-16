package firstboot

import (
	"errors"
	"net/url"
	"strings"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
)

// Only these installer defaults may be exposed before the token is verified.
type domainDefaults struct {
	ManagementOrigin           string `json:"management_origin"`
	EmployeeOrigin             string `json:"employee_origin"`
	ManagementEditable         bool   `json:"management_editable"`
	EmployeeUsesManagementHost bool   `json:"employee_uses_management_host"`
}

func (c *configuration) validateDomains(d domainDefaults) error {
	// Preserve omitted fields. Only an explicit employee address should pin
	// the issuer in the database, even when its value matches the default.
	management := d.ManagementOrigin
	if c.ManagementOrigin != "" {
		value, ok := model.NormalizeSystemOrigin(c.ManagementOrigin)
		if !ok {
			return errors.New("请核对管理域名和 HTTPS 端口。")
		}
		current, err := url.Parse(d.ManagementOrigin)
		next, _ := url.Parse(value)
		if err != nil || current.Host == "" || next.Port() != current.Port() {
			return errors.New("管理入口须保留安装时的 HTTPS 端口。")
		}
		if !d.ManagementEditable && value != d.ManagementOrigin {
			return errors.New("当前安装使用已有证书，请保留原管理地址。")
		}
		c.ManagementOrigin, management = value, value
	}
	employee := d.EmployeeOrigin
	if c.EmployeeOrigin != "" {
		value, ok := model.NormalizeSystemOrigin(c.EmployeeOrigin)
		if !ok {
			return errors.New("请核对员工域名和 HTTPS 端口。")
		}
		c.EmployeeOrigin, employee = value, value
	} else if d.EmployeeUsesManagementHost && management != d.ManagementOrigin {
		base, _ := url.Parse(management)
		original, err := url.Parse(d.EmployeeOrigin)
		if err != nil || original.Host == "" {
			return errors.New("请核对安装时的员工地址。")
		}
		employee = "https://" + strings.TrimSuffix(base.Host, ":"+base.Port())
		if port := original.Port(); port != "" {
			employee += ":" + port
		}
	}
	if c.GuestOrigin != "" {
		value, ok := model.NormalizeSystemOrigin(c.GuestOrigin)
		if _, err := portaldevice.HTTPSOrigin(value); !ok || err != nil {
			return errors.New("请填写访客能访问的 HTTPS 域名或 IP，可附带端口。")
		}
		c.GuestOrigin = value
	}
	if management != "" && management == employee ||
		c.GuestOrigin != "" && (c.GuestOrigin == management || c.GuestOrigin == employee) {
		return errors.New("管理、员工和访客入口须使用不同的 HTTPS 地址。")
	}
	return nil
}
