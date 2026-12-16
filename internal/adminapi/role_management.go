package adminapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"halocta/internal/model"
	"halocta/internal/store"
)

func roleError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrRoleRevision), errors.Is(err, store.ErrRoleInUse):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrObjectExists):
		writeErr(w, http.StatusConflict, "这个角色名已被使用")
	case errors.Is(err, store.ErrRoleScope):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		mapStoreErr(w, err, "management role")
	}
}

func (s *Server) handleAdminRoles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !certAdmin(r) {
		writeErr(w, 403, "需要系统管理员权限")
		return
	}
	db, ok := s.Store.(roleStore)
	if !ok || s.adminLister() == nil {
		writeErr(w, 501, "管理员角色服务不可用")
		return
	}
	if r.Method == http.MethodGet {
		roles, err := db.ListAdminRoles(r.Context())
		if err != nil {
			roleError(w, err)
			return
		}
		admins, err := s.adminLister().ListAdmins(r.Context())
		if err != nil {
			roleError(w, err)
			return
		}
		counts := make(map[string]int)
		for _, a := range admins {
			if isSuper(a.Role) {
				counts["super_admin"]++
			} else {
				counts[a.Role]++
			}
		}
		for _, id := range []string{"super_admin", "policy_admin", "operator", "auditor"} {
			roles = append(roles, store.AdminRole{ID: id, Name: roleLabels[id], Builtin: true, Permissions: builtinPermissions(id), Assigned: counts[id], Revision: 1})
		}
		writeJSON(w, 200, map[string]any{"catalog": permissionCatalog, "roles": roles})
		return
	}
	var fields struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
		Revision    int64    `json:"revision"`
	}
	del := r.Method == http.MethodDelete
	id := r.PathValue("id")
	if r.Method != http.MethodPost && !strings.HasPrefix(id, "custom_") {
		writeErr(w, 403, "内置角色不可修改")
		return
	}
	if del {
		fields.Revision, _ = strconv.ParseInt(r.URL.Query().Get("revision"), 10, 64)
	} else {
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10))
		dec.DisallowUnknownFields()
		if dec.Decode(&fields) != nil || dec.Decode(new(any)) != io.EOF {
			writeErr(w, 400, "请提交完整的角色定义")
			return
		}
		fields.Name = strings.TrimSpace(fields.Name)
		fields.Description = strings.TrimSpace(fields.Description)
		if fields.Name == "" || utf8.RuneCountInString(fields.Name) > 64 || strings.IndexFunc(fields.Name, unicode.IsControl) >= 0 || utf8.RuneCountInString(fields.Description) > 512 || strings.ContainsRune(fields.Description, 0) {
			writeErr(w, 400, "角色名称为 1 至 64 个字符，描述最多 512 个字符")
			return
		}
		for key, name := range roleLabels {
			if strings.EqualFold(fields.Name, key) || strings.EqualFold(fields.Name, name) || strings.EqualFold(fields.Name, "超级管理员") {
				writeErr(w, 400, "不能使用内置角色名称")
				return
			}
		}
		if err := validPermissions(fields.Permissions); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		slices.Sort(fields.Permissions)
	}
	if r.Method == http.MethodPost {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			writeErr(w, 500, "无法生成角色标识")
			return
		}
		id = "custom_" + hex.EncodeToString(raw[:])
		fields.Revision = 0
	} else if fields.Revision < 1 {
		writeErr(w, 400, "请提交当前角色版本")
		return
	}
	role, err := db.SaveAdminRole(r.Context(), currentUser(r), store.AdminRole{
		ID: id, Name: fields.Name, Description: fields.Description, Permissions: fields.Permissions, Revision: fields.Revision,
	}, del)
	if err != nil {
		roleError(w, err)
		return
	}
	if del {
		writeJSON(w, 200, map[string]string{"deleted": id})
		return
	}
	status := 200
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	writeJSON(w, status, role)
}

// Scope is assigned separately from the role, so the same independent template
// can be reused at different sites. Do not retain unused scope for future edits.
func (s *Server) validateScope(r *http.Request, id string, scope store.AdminScope) (int64, error) {
	if roleAllowed(id, "read") {
		if scope.GlobalAccess || len(scope.Sites) > 0 || len(scope.Portals) > 0 || scope.ValidUntil != nil {
			return 0, errors.New("内置角色使用固定范围，请改用自定义角色来限制范围或有效期")
		}
		return 0, nil
	}
	db, ok := s.Store.(roleStore)
	if !ok || !strings.HasPrefix(id, "custom_") {
		return 0, errors.New("unknown role")
	}
	roles, err := db.ListAdminRoles(r.Context())
	if err != nil {
		return 0, errors.New("无法读取角色")
	}
	var chosen store.AdminRole
	for _, role := range roles {
		if role.ID == id {
			chosen = role
			break
		}
	}
	if chosen.ID == "" || validPermissions(chosen.Permissions) != nil {
		return 0, errors.New("请选择有效的角色")
	}
	if len(scope.Sites) > 1000 || len(scope.Portals) > 1000 || scope.ValidUntil != nil && !scope.ValidUntil.After(time.Now()) {
		return 0, store.ErrRoleScope
	}
	for _, ids := range [][]string{scope.Sites, scope.Portals} {
		seen := map[string]bool{}
		for _, v := range ids {
			if v == "" || v == "-" || seen[v] || strings.ContainsRune(v, 0) {
				return 0, store.ErrRoleScope
			}
			seen[v] = true
		}
	}
	pages := map[string]bool{}
	for _, perm := range chosen.Permissions {
		pages[permissionScopes[perm]] = true
	}
	if scope.GlobalAccess && !pages["global"] || len(scope.Sites) > 0 && !pages["site"] && !pages["portal"] || len(scope.Portals) > 0 && (!pages["portal"] || len(scope.Sites) == 0) || len(scope.Sites) > 0 && !pages["site"] && len(scope.Portals) == 0 {
		return 0, store.ErrRoleScope
	}
	if len(effectivePermissions(chosen.Permissions, scope)) == 0 {
		return 0, errors.New("角色在当前范围内没有有效权限，请指定站点、门户或实例权限")
	}
	return chosen.Revision, nil
}

// Delegated portal readers receive only labels and status for the exact
// immutable portal identities in their binding, never workflows or credentials.
func delegatedPortalSettings(portal model.PortalSettings, identities []string) map[string]any {
	summary := func(p model.PortalSettings) map[string]any {
		return map[string]any{"portal_name": p.PortalName, "portal_path": p.Path(), "app_scope": p.AppScope,
			"enabled": p.Enabled, "gateway_enabled": p.GatewayEnabled, "disabled": p.Disabled}
	}
	result := map[string]any{}
	if slices.Contains(identities, "default") {
		result = summary(portal)
	}
	list := []map[string]any{}
	for _, p := range portal.Portals {
		if model.ValidPortalAppScope(p.AppScope) && slices.Contains(identities, p.AppScope) {
			list = append(list, summary(p))
		}
	}
	result["portals"] = list
	return result
}

// A portal snapshot may also be referenced by another concurrent request.
// Copy the nested list before removing identities.
func portalWithoutApproverLists(src *model.PortalSettings) *model.PortalSettings {
	if src == nil {
		return nil
	}
	out := *src
	out.SponsorUsers, out.SponsorDirectory = nil, nil
	out.Portals = slices.Clone(src.Portals)
	for i := range out.Portals {
		out.Portals[i].SponsorUsers, out.Portals[i].SponsorDirectory = nil, nil
	}
	return &out
}
