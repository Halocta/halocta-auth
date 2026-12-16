package model

import (
	"bytes"
	"encoding/base64"
	"errors"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"regexp"
	"strings"
	"unicode/utf8"

	"halocta/internal/brand"
)

type PortalPage struct {
	Primary    string `json:"primary,omitempty"`
	Background string `json:"background,omitempty"`
	Success    string `json:"success,omitempty"`
	Brand      string `json:"brand"`
	Title      string `json:"title"`
	Welcome    string `json:"welcome"`
	Footer     string `json:"footer"`
	Layout     string `json:"layout,omitempty"`
	Theme      string `json:"theme"`
	Logo       string `json:"logo,omitempty"`
}

var portalColor = regexp.MustCompile("^#[0-9A-Fa-f]{6}$")

func (p PortalPage) Validate() error {
	if (p.Primary != "" && !portalColor.MatchString(p.Primary)) || (p.Background != "" && !portalColor.MatchString(p.Background)) ||
		utf8.RuneCountInString(p.Success) > 480 {
		return errors.New("请检查门户颜色和成功提示")
	}
	if utf8.RuneCountInString(p.Brand) > 64 || utf8.RuneCountInString(p.Title) > 96 ||
		utf8.RuneCountInString(p.Welcome) > 480 || utf8.RuneCountInString(p.Footer) > 240 {
		return errors.New("页面文字超过长度限制")
	}
	if p.Layout != "" && p.Layout != "classic" {
		return errors.New("请选择内置页面样式")
	}
	switch p.Theme {
	case "", "ocean", "forest", "plum", "graphite":
	default:
		return errors.New("请选择内置主题色")
	}
	if p.Logo == "" {
		return nil
	}
	prefix, encoded, ok := strings.Cut(p.Logo, ",")
	format := map[string]string{"data:image/png;base64": "png", "data:image/jpeg;base64": "jpeg"}[prefix]
	if !ok || format == "" || len(encoded) > base64.StdEncoding.EncodedLen(64<<10) {
		return errors.New("标志须为 64 KB 以内的 PNG 或 JPEG 图片")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(data) > 64<<10 {
		return errors.New("标志图片数据无效")
	}
	cfg, actual, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil || format != actual || cfg.Width < 1 || cfg.Height < 1 || cfg.Width > 1024 || cfg.Height > 1024 {
		return errors.New("请上传宽高均不超过 1024 像素的 PNG 或 JPEG 标志")
	}
	if _, _, err := image.Decode(bytes.NewReader(data)); err != nil {
		return errors.New("标志图片不完整")
	}
	return nil
}

func (p PortalPage) WithDefaults() PortalPage {
	if strings.TrimSpace(p.Brand) == "" {
		p.Brand = brand.Auth + " · 网络接入"
	}
	if strings.TrimSpace(p.Title) == "" {
		p.Title = "登录访客网络"
	}
	return p
}
