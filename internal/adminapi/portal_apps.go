package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"halocta/internal/model"
	"halocta/internal/store"
)

type portalAppStore interface {
	PortalApps(context.Context, string) (map[string]model.PortalApp, error)
	SavePortalApp(context.Context, string, string, model.PortalApp) error
}
type portalProfileAppStore interface {
	PortalProfileApps(context.Context, string) (map[string]model.PortalApp, error)
	SavePortalProfileApp(context.Context, string, string, string, model.PortalApp) error
}

type portalAppView struct {
	Organization string `json:"organization"`
	ClientID     string `json:"client_id"`
	HasSecret    bool   `json:"has_secret"`
}

func appView(app model.PortalApp) portalAppView {
	return portalAppView{app.Organization, app.ClientID, app.Secret != ""}
}

func (s *Server) handlePortalApps(w http.ResponseWriter, r *http.Request) {
	st, ok := s.Store.(portalAppStore)
	if !ok {
		writeErr(w, 501, "site application store unavailable")
		return
	}
	site := r.PathValue("site")
	w.Header().Set("Cache-Control", "no-store")
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || (len(query) > 0 && (len(query) != 1 || len(query["portal"]) != 1 || !model.ValidPortalAppScope(query.Get("portal")))) {
		writeErr(w, 400, "门户应用标识无效")
		return
	}
	scope := query.Get("portal")
	profiles, hasProfiles := s.Store.(portalProfileAppStore)
	if scope != "" {
		if !hasProfiles || s.settingStore() == nil {
			writeErr(w, 501, "portal application store unavailable")
			return
		}
		raw, err := s.settingStore().GetSetting(r.Context(), "portal")
		if mapStoreErr(w, err, "portal") {
			return
		}
		var settings model.PortalSettings
		if json.Unmarshal(raw, &settings) != nil {
			writeErr(w, 500, "portal settings unavailable")
			return
		}
		if !settings.AnyPortal(func(p model.PortalSettings) bool { return p.AppScope == scope }) {
			writeErr(w, 404, "门户不存在，请刷新列表后重试")
			return
		}
	}
	if r.Method == http.MethodGet {
		var apps map[string]model.PortalApp
		if scope != "" {
			apps, err = profiles.PortalProfileApps(r.Context(), site)
		} else {
			apps, err = st.PortalApps(r.Context(), site)
		}
		if mapStoreErr(w, err, "site") {
			return
		}
		out := map[string]portalAppView{}
		for _, provider := range []string{"wecom", "wechat", "teams"} {
			if app, ok := apps[model.PortalAppKey(scope, provider)]; ok {
				out[provider] = appView(app)
			}
		}
		writeJSON(w, 200, out)
		return
	}
	provider := r.PathValue("provider")
	var app model.PortalApp
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := decode(r, &app); err != nil {
		writeErr(w, 400, "应用配置格式无效")
		return
	}
	app.Organization = strings.TrimSpace(app.Organization)
	app.ClientID = strings.TrimSpace(app.ClientID)
	if !app.ValidIDs(provider) {
		if provider == "wechat" {
			writeErr(w, 400, "微信网站应用的企业 ID 须留空，AppID 须以 wx 开头并接 16 位小写十六进制字符")
			return
		}
		writeErr(w, 400, "请检查企业 ID 和应用 ID 的格式")
		return
	}
	if len(app.Secret) > 4096 || strings.TrimSpace(app.Secret) != app.Secret || strings.ContainsAny(app.Secret, "\x00\r\n\t") {
		writeErr(w, 400, "应用密钥格式无效")
		return
	}
	if scope != "" {
		err = profiles.SavePortalProfileApp(r.Context(), site, scope, provider, app)
	} else {
		err = st.SavePortalApp(r.Context(), site, provider, app)
	}
	if errors.Is(err, store.ErrPortalSecretRequired) {
		writeErr(w, 400, err.Error())
		return
	}
	if mapStoreErr(w, err, "site") {
		return
	}
	s.audit(r, "site.portal-app.save", map[string]any{"site": site, "provider": provider, "app_scope": scope})
	s.configChanged(r)
	writeJSON(w, 200, portalAppView{app.Organization, app.ClientID, true})
}

// Each provider is delivered only for the enabled portal that requested it.
// Never fall back to a default credential for a separately configured portal.
func (s *Server) portalAppsForNode(ctx context.Context, site string, root *model.PortalSettings) (map[string]model.PortalApp, error) {
	st, ok := s.Store.(portalAppStore)
	if !ok {
		return nil, nil
	}
	result := map[string]model.PortalApp{}
	var legacy, profiles map[string]model.PortalApp
	var err error
	for _, portal := range append([]model.PortalSettings{*root}, root.Portals...) {
		if portal.Disabled || !(portal.WeCom || portal.WeComLogin || portal.WeChat || portal.Teams) {
			continue
		}
		if portal.AppScope == "" && legacy == nil {
			legacy, err = st.PortalApps(ctx, site)
		}
		if portal.AppScope != "" && profiles == nil {
			db, ok := s.Store.(portalProfileAppStore)
			if !ok {
				return nil, errors.New("per-portal applications unavailable")
			}
			profiles, err = db.PortalProfileApps(ctx, site)
		}
		if err != nil {
			return nil, err
		}
		apps := legacy
		if portal.AppScope != "" {
			apps = profiles
		}
		for provider, enabled := range map[string]bool{"wecom": portal.WeCom || portal.WeComLogin, "wechat": portal.WeChat, "teams": portal.Teams} {
			key := model.PortalAppKey(portal.AppScope, provider)
			if a, ok := apps[key]; enabled && ok {
				result[key] = a
			}
		}
	}
	return result, nil
}
