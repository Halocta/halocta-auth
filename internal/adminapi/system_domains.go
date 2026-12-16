package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"

	"halocta/internal/model"
	"halocta/internal/portaldevice"
	"halocta/internal/store"
)

// Management and employee sign-in are owned by the installation and OIDC
// settings respectively. Only the Portal planning default lives here.
const domainSection = "system-domains"

type systemDomains struct {
	Management string   `json:"management_origin,omitempty"`
	Employee   string   `json:"employee_origin,omitempty"`
	Guest      string   `json:"guest_origin,omitempty"`
	Names      []string `json:"certificate_names,omitempty"`
}

func (s *Server) serviceOrigins(ctx context.Context, admin bool) (systemDomains, error) {
	var d systemDomains
	d.Management, _ = model.NormalizeSystemOrigin(s.NativeRelease.Management)
	if !admin {
		return d, nil
	}
	var issuer string
	if db, ok := s.Store.(interface {
		SSOIssuer(context.Context) (string, error)
	}); ok {
		var err error
		issuer, err = db.SSOIssuer(ctx)
		if err != nil {
			return d, err
		}
	}
	if issuer == "" {
		issuer = os.Getenv("HALOCTA_SSO_ISSUER")
	}
	if model.ValidSSOIssuer(issuer) {
		d.Employee, _ = model.NormalizeSystemOrigin(strings.TrimSuffix(issuer, "/employee/oidc"))
	}
	return d, nil
}

func (s *Server) guestDefault(ctx context.Context) (string, error) {
	db := s.settingStore()
	if db == nil {
		return "", nil
	}
	raw, err := db.GetSetting(ctx, domainSection)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	var saved struct {
		Guest string `json:"guest_origin"`
	}
	if err = json.Unmarshal(raw, &saved); err != nil {
		return "", err
	}
	return saved.Guest, nil
}

func (d systemDomains) reserved(raw string) bool {
	// Accept DNS's optional root dot for comparison, even where a particular
	// device would reject it later in the export validation.
	origin, ok := model.NormalizeSystemOrigin(raw)
	if !ok && strings.HasPrefix(raw, "https://") {
		host, port, split := strings.Cut(strings.TrimPrefix(raw, "https://"), ":")
		if strings.HasSuffix(host, ".") {
			raw = strings.TrimSuffix(host, ".")
			if split {
				raw += ":" + port
			}
			origin, ok = model.NormalizeSystemOrigin(raw)
		}
	}
	return ok && (origin == d.Management || origin == d.Employee)
}

func (d systemDomains) checkDedicatedOrigins(portal *model.PortalSettings) error {
	if portal != nil && portal.AnyPortal(func(p model.PortalSettings) bool {
		return p.PortalOrigin != "" && (d.reserved(p.PortalOrigin) || p.PortalOrigin == d.Guest)
	}) {
		return errors.New("门户独立域名不能使用管理台、员工登录或共享访客入口地址")
	}
	return nil
}

// Canonicalize before validating uniqueness or persisting settings. Blank
// values always refer to the listener, even if the default portal has an alias.
func (s *Server) preparePortalOrigins(ctx context.Context, portal *model.PortalSettings) (int, error) {
	if !portal.AnyPortal(func(p model.PortalSettings) bool { return p.PortalOrigin != "" }) {
		return 0, nil
	}
	normalize := func(p *model.PortalSettings) bool {
		if p.PortalOrigin == "" {
			return true
		}
		origin, ok := model.NormalizePortalOrigin(p.PortalOrigin)
		p.PortalOrigin = origin
		return ok
	}
	if !normalize(portal) {
		return 400, errors.New("请使用门户独立 HTTPS 域名，可附带端口，不含路径或参数")
	}
	for i := range portal.Portals {
		if !normalize(&portal.Portals[i]) {
			return 400, errors.New("请使用门户独立 HTTPS 域名，可附带端口，不含路径或参数")
		}
	}
	d, err := s.serviceOrigins(ctx, true)
	if err == nil {
		d.Guest, err = s.guestDefault(ctx)
	}
	if err != nil {
		return 500, errors.New("无法核对系统域名，请稍后重试")
	}
	if err := d.checkDedicatedOrigins(portal); err != nil {
		return 400, err
	}
	return 0, nil
}

func (s *Server) portalOriginInUse(ctx context.Context, origin string) (bool, error) {
	db := s.settingStore()
	if db == nil {
		return false, nil
	}
	raw, err := db.GetSetting(ctx, "portal")
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var portal model.PortalSettings
	if err := json.Unmarshal(raw, &portal); err != nil {
		return false, err
	}
	return portal.AnyPortal(func(p model.PortalSettings) bool {
		return p.PortalOrigin != "" && p.PortalOrigin == origin
	}), nil
}

func (s *Server) systemDomains(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	admin := certAdmin(r)
	if r.Method == http.MethodPut && !admin {
		writeErr(w, 403, "administrator required")
		return
	}
	var input struct {
		Guest *string `json:"guest_origin"`
	}
	if r.Method == http.MethodPut {
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if dec.Decode(&input) != nil || dec.Decode(&struct{}{}) != io.EOF || input.Guest == nil {
			writeErr(w, 400, "请提交访客入口，留空可清除默认值")
			return
		}
		s.originWrites.Lock()
		defer s.originWrites.Unlock()
	}
	ctx := r.Context()
	d, err := s.serviceOrigins(ctx, admin)
	if err != nil {
		writeErr(w, 500, "无法读取员工登录地址")
		return
	}
	if r.Method == http.MethodPut {
		if *input.Guest != "" {
			origin, ok := model.NormalizeSystemOrigin(*input.Guest)
			if _, err := portaldevice.HTTPSOrigin(origin); !ok || err != nil || d.reserved(origin) {
				writeErr(w, 400, "请使用独立于管理台和员工登录的访客 HTTPS 地址，不含路径或参数")
				return
			}
			used, err := s.portalOriginInUse(ctx, origin)
			if err != nil {
				writeErr(w, 500, "无法核对门户独立域名")
				return
			}
			if used {
				writeErr(w, 400, "共享访客入口不能使用门户独立域名")
				return
			}
			d.Guest = origin
		}
		db := s.settingStore()
		data, _ := json.Marshal(map[string]string{"guest_origin": d.Guest})
		if db == nil || db.PutSetting(ctx, domainSection, data) != nil {
			writeErr(w, 500, "无法保存访客入口")
			return
		}
		s.audit(r, "system.domains.update", map[string]any{"guest_origin": d.Guest})
	} else if d.Guest, err = s.guestDefault(ctx); err != nil {
		writeErr(w, 500, "无法读取访客入口")
		return
	}

	// A SAN indicates certificate coverage only. Never use it as a route,
	// auto-select it or expose certificate/key data in the address response.
	if db, ok := s.Store.(interface {
		ManagementHTTPSLeaf(context.Context) (string, error)
	}); admin && ok {
		if leaf, err := db.ManagementHTTPSLeaf(ctx); err == nil && leaf != "" {
			if cert, err := parsePublicCertificate(leaf); err == nil {
				for _, name := range cert.DNSNames {
					name = strings.ToLower(name)
					if portaldevice.ValidHost(strings.TrimPrefix(name, "*.")) {
						d.Names = append(d.Names, name)
					}
				}
				slices.Sort(d.Names)
				d.Names = slices.Compact(d.Names)
			}
		}
	}
	writeJSON(w, 200, d)
}

func (s *Server) checkPortalOrigins(ctx context.Context, plan portalPlan, portal *model.PortalSettings) error {
	if plan.Origin == "" && len(plan.Sites) == 0 && !slices.ContainsFunc(plan.Devices, func(d portalDevicePlan) bool { return d.LoginOrigin != "" }) {
		return nil
	}
	d, err := s.serviceOrigins(ctx, true)
	if err != nil {
		return errors.New("无法核对系统域名，请稍后重试")
	}
	if d.reserved(plan.Origin) {
		return errors.New("访客入口不能使用管理台或员工登录地址")
	}
	d.Guest, _ = model.NormalizeSystemOrigin(plan.Origin)
	if err := d.checkDedicatedOrigins(portal); err != nil {
		return err
	}
	for _, dev := range plan.Devices {
		if d.reserved(dev.LoginOrigin) {
			return errors.New("外置登录域名不能使用管理台或员工登录地址")
		}
		if dev.Bridge != nil {
			for _, ap := range dev.Bridge.AccessPoints {
				if d.reserved("https://" + ap) {
					return errors.New("FortiAP 端点不能使用管理台或员工登录地址")
				}
			}
		}
		if d.reserved(dev.ControllerOrigin) {
			return errors.New("设备登录地址不能使用管理台或员工登录地址")
		}
	}
	for _, site := range plan.Sites {
		if d.reserved(site.Upstream) {
			return errors.New("站点后端不能使用管理台或员工登录地址")
		}
	}
	return nil
}
