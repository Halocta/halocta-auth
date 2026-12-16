package model

import (
	"errors"
	"slices"
)

// Missing settings preserve the original form for existing installations.
type PortalFieldSettings map[string]string

type PortalField struct {
	Key, Input, Label, Type, Autocomplete string
	Max                                   int
}

var portalFields = []PortalField{
	{"name", "applicant", "访客姓名或称呼", "text", "name", 64},
	{"email", "contact_email", "邮箱", "email", "email", 254},
	{"phone", "phone", "电话", "tel", "tel", 32},
	{"company", "company", "公司", "text", "organization", 100},
	{"purpose", "purpose", "来访事由", "text", "off", 120},
}

func PortalFields() []PortalField { return slices.Clone(portalFields) }

func (fields PortalFieldSettings) Validate() error {
	for key, mode := range fields {
		if !slices.ContainsFunc(portalFields, func(field PortalField) bool { return key == field.Key }) {
			return errors.New("访客表单含有不支持的字段")
		}
		if mode != "required" && mode != "optional" && mode != "hidden" {
			return errors.New("访客字段应设为必填、选填或隐藏")
		}
	}
	return nil
}

func (fields PortalFieldSettings) Mode(key, method string) string {
	if mode, ok := fields[key]; ok {
		return mode
	}
	if method != "signup" && key == "name" {
		return "required"
	}
	if method == "request-sponsor" && key == "purpose" {
		return "optional"
	}
	return "hidden"
}
