package adminapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"halocta/internal/store"
)

// Pages use the same stable identifiers as console bookmarks. A page with no
// delegated actions remains visible in the catalogue as a reserved operation.
// These are NOT URL prefixes. Every delegated HTTP route is mapped below.
type permissionPage struct {
	Page    string   `json:"page"`
	Actions []string `json:"actions"`
	Scope   string   `json:"scope"`
}

func pagePermissions(page, scope, actions string) permissionPage {
	return permissionPage{page, append([]string{}, strings.Fields(actions)...), scope}
}

var permissionCatalog = []permissionPage{
	pagePermissions("dashboard", "global", ""),
	pagePermissions("active-sessions", "site", "view disconnect export"),
	pagePermissions("reports", "global", ""),
	pagePermissions("authentication-log", "site", "view export"),
	pagePermissions("radius-authorization", "site", "view"),
	pagePermissions("tacacs-authorization", "site", "view export"),
	pagePermissions("tacacs-accounting", "site", "view export"),
	pagePermissions("audit-logs", "global", "view export"),
	pagePermissions("devices", "global", "view export"),
	pagePermissions("access-points", "global", "view"),
	pagePermissions("device-groups", "global", "view export"),
	pagePermissions("dhcp-service", "global", ""),
	pagePermissions("endpoint-details", "global", ""),
	pagePermissions("endpoints", "global", "view create edit delete export"),
	pagePermissions("endpoint-discovery", "global", ""),
	pagePermissions("endpoint-groups", "global", "view create edit delete export"),
	pagePermissions("oui", "global", "view"),
	pagePermissions("users", "global", "view export"),
	pagePermissions("user-groups", "global", "view export"),
	pagePermissions("identity-sources", "global", "view export"),
	pagePermissions("identity-sequences", "global", "view export"),
	pagePermissions("policy", "global", ""),
	pagePermissions("policy-simulation", "global", ""),
	pagePermissions("conditions", "global", "view create edit delete export"),
	pagePermissions("authorization-profiles", "global", "view create edit delete export"),
	pagePermissions("shell-profiles", "global", "view create edit delete export"),
	pagePermissions("command-sets", "global", "view create edit delete export"),
	pagePermissions("portal", "portal", "view grants revoke"),
	pagePermissions("sso", "global", ""),
	pagePermissions("sso-adfs", "global", ""),
	pagePermissions("sso-endpoints", "global", ""),
	pagePermissions("ca-workbench", "global", ""),
	pagePermissions("ca-inventory", "global", ""),
	pagePermissions("ca-requests", "global", ""),
	pagePermissions("ca", "global", ""),
	pagePermissions("ca-templates", "global", ""),
	pagePermissions("deployment", "global", ""),
	pagePermissions("deployment-planner", "global", ""),
	pagePermissions("https-endpoints", "global", ""),
	pagePermissions("radius-settings", "global", ""),
	pagePermissions("tacacs-settings", "global", ""),
	pagePermissions("pki", "global", "view export"),
	pagePermissions("admin-access", "global", ""),
	pagePermissions("admins", "global", ""),
	pagePermissions("rbac", "global", ""),
	pagePermissions("compliance", "global", ""),
	pagePermissions("logging", "global", "view export"),
	pagePermissions("backup", "global", ""),
	pagePermissions("general-settings", "global", ""),
	pagePermissions("enrollment-settings", "global", ""),
}

var permissionScopes = func() map[string]string {
	out := map[string]string{}
	for _, p := range permissionCatalog {
		for _, op := range p.Actions {
			out[p.Page+"."+op] = p.Scope
		}
	}
	return out
}()

var roleLabels = map[string]string{
	"admin": "管理员", "super_admin": "系统管理员", "policy_admin": "策略管理员", "operator": "运维员", "auditor": "审计员",
}

func builtinPermissions(role string) []string {
	if isSuper(role) {
		return []string{"*"}
	}
	if !roleAllowed(role, "read") {
		return []string{}
	}
	out := []string{"policy-simulation.run", "portal.preview"}
	for _, p := range permissionCatalog {
		switch p.Page {
		case "sso", "sso-adfs", "sso-endpoints", "https-endpoints", "backup", "enrollment-settings", "admin-access", "admins", "rbac":
			continue
		}
		out = append(out, p.Page+".view")
		if slices.Contains(p.Actions, "export") {
			out = append(out, p.Page+".export")
		}
		if roleAllowed(role, "config") {
			switch p.Page {
			case "conditions", "command-sets", "shell-profiles", "authorization-profiles", "endpoints", "devices", "access-points", "policy":
				out = append(out, p.Page+".create", p.Page+".edit", p.Page+".delete")
			case "compliance":
				out = append(out, p.Page+".run")
			}
		}
	}
	if roleAllowed(role, "ops") {
		out = append(out, "active-sessions.disconnect")
	}
	return out
}

type scopedAccess struct {
	Role store.AdminRole
	store.AdminScope
}
type scopedAccessKey struct{}

func customScope(r *http.Request) (sites []string, portals []string, custom bool) {
	access, ok := r.Context().Value(scopedAccessKey{}).(*scopedAccess)
	if !ok {
		return nil, nil, false
	}
	return access.Sites, access.Portals, true
}

func hasPermission(r *http.Request, perm string) bool {
	if access, ok := r.Context().Value(scopedAccessKey{}).(*scopedAccess); ok {
		return slices.Contains(access.Role.Permissions, perm)
	}
	role, _ := r.Context().Value(roleKey).(string)
	return isSuper(role) || slices.Contains(builtinPermissions(role), perm)
}

type roleStore interface {
	ListAdminRoles(context.Context) ([]store.AdminRole, error)
	AdminRoleBindings(context.Context) (map[string]store.AdminScope, error)
	ResolveAdminRole(context.Context, string, string) (store.AdminRole, store.AdminScope, error)
	SaveAdminRole(context.Context, string, store.AdminRole, bool) (store.AdminRole, error)
	UpsertScopedAdminAccount(context.Context, string, string, string, store.AdminScope, int64) error
}

func validPermissions(perms []string) error {
	if len(perms) == 0 || len(perms) > len(permissionScopes) {
		return errors.New("请至少选择一项有效权限")
	}
	seen := map[string]bool{}
	for _, perm := range perms {
		if permissionScopes[perm] == "" || seen[perm] {
			return errors.New("权限已保留、无效或重复")
		}
		seen[perm] = true
	}
	for _, perm := range perms {
		page, _, _ := strings.Cut(perm, ".")
		if !seen[page+".view"] {
			return errors.New("操作权限必须同时具备本页查看权限")
		}
		switch perm {
		case "shell-profiles.create", "shell-profiles.edit":
			if !seen["command-sets.view"] {
				return errors.New("维护登录权限需要查看命令规则")
			}
		case "endpoints.create", "endpoints.edit":
			if !seen["endpoint-groups.view"] {
				return errors.New("维护终端需要查看终端组")
			}
		case "portal.revoke":
			if !seen["portal.grants"] {
				return errors.New("撤销授权需要查看门户终端授权")
			}
		}
	}
	return nil
}

func effectivePermissions(perms []string, scope store.AdminScope) []string {
	allowed := []string{}
	for _, permission := range perms {
		switch permissionScopes[permission] {
		case "global":
			if !scope.GlobalAccess {
				continue
			}
		case "site":
			if len(scope.Sites) == 0 {
				continue
			}
		case "portal":
			if len(scope.Sites) == 0 || len(scope.Portals) == 0 {
				continue
			}
		default:
			continue
		}
		allowed = append(allowed, permission)
	}
	return allowed
}

func (s *Server) resolveCustomRole(ctx context.Context, user, role string) (*scopedAccess, error) {
	db, ok := s.Store.(roleStore)
	if !ok || !strings.HasPrefix(role, "custom_") {
		return nil, store.ErrNotFound
	}
	resolved, scope, err := db.ResolveAdminRole(ctx, user, role)
	if err != nil {
		return nil, err
	}
	if resolved.ID != role || validPermissions(resolved.Permissions) != nil || (scope.ValidUntil != nil && !time.Now().Before(*scope.ValidUntil)) {
		return nil, store.ErrNotFound
	}
	resolved.Permissions = effectivePermissions(resolved.Permissions, scope)
	if len(resolved.Permissions) == 0 {
		return nil, store.ErrNotFound
	}
	return &scopedAccess{resolved, scope}, nil
}

// Always check the pattern selected by net/http. Different path spellings,
// extra segments or new subresources must never inherit a parent permission.
func allowCustomRequest(r *http.Request) bool {
	has := func(perm string) bool { return hasPermission(r, perm) }
	switch r.Pattern {
	case "GET /v1/me", "POST /v1/logout", "POST /v1/password":
		return true
	case "GET /v1/sites":
		sites, _, _ := customScope(r)
		return len(sites) > 0 && (has("portal.view") || has("active-sessions.view") || has("authentication-log.view") || has("tacacs-authorization.view") || has("tacacs-accounting.view") || has("radius-authorization.view"))
	case "GET /v1/access/sources":
		return has("active-sessions.view") || has("authentication-log.view") || has("tacacs-authorization.view") || has("tacacs-accounting.view") || has("radius-authorization.view")
	case "GET /v1/access/{source}/{resource}":
		return r.PathValue("source") == "local" && customLogRequest(r, r.PathValue("resource"))
	case "GET /v1/authlog", "GET /v1/acct", "GET /v1/authzlog", "GET /v1/sessions":
		return customLogRequest(r, strings.TrimPrefix(r.Pattern, "GET /v1/"))
	case "GET /v1/sessions/guests":
		return has("active-sessions.view") && has("portal.grants")
	case "GET /v1/sessions/{id}/timeline":
		return has("active-sessions.view")
	case "GET /v1/session-disconnects/{id}", "DELETE /v1/sessions/{protocol}/{id}":
		return has("active-sessions.disconnect")
	case "GET /v1/sites/{site}/portal-grants":
		return has("portal.grants")
	case "POST /v1/sites/{site}/portal-grants/revoke":
		return has("portal.revoke")
	case "GET /v1/settings/{section}":
		return r.PathValue("section") == "portal" && has("portal.view")
	case "GET /v1/oui":
		return has("oui.view")
	case "GET /v1/oui/lookup":
		return has("oui.view") || has("endpoints.view")
	case "GET /v1/audit":
		return has("audit-logs.view")
	case "GET /v1/devices":
		return has("devices.view")
	case "GET /v1/access-points":
		return has("access-points.view")
	case "GET /v1/users":
		return has("users.view")
	case "GET /v1/identity-sources":
		return has("identity-sources.view")
	case "GET /v1/identity-sequences":
		return has("identity-sequences.view")
	case "GET /v1/certificates":
		return has("pki.view")
	case "GET /v1/log-targets":
		return has("logging.view")
	case "GET /v1/groups/{kind}", "POST /v1/groups/{kind}", "PUT /v1/groups/{kind}/{name}", "DELETE /v1/groups/{kind}/{name}":
		switch kind := r.PathValue("kind"); kind {
		case "device", "user":
			return r.Method == http.MethodGet && has(kind+"-groups.view")
		case "endpoint":
			return has("endpoint-groups." + crudAction(r.Method))
		}
	case "GET /v1/endpoints", "POST /v1/endpoints", "PUT /v1/endpoints/{mac}", "DELETE /v1/endpoints/{mac}":
		return has("endpoints." + crudAction(r.Method))
	case "GET /v1/command-sets", "POST /v1/command-sets", "PUT /v1/command-sets/{name}", "DELETE /v1/command-sets/{name}":
		return has("command-sets." + crudAction(r.Method))
	case "GET /v1/time-ranges", "POST /v1/time-ranges", "PUT /v1/time-ranges/{name}", "DELETE /v1/time-ranges/{name}":
		return has("conditions." + crudAction(r.Method))
	case "GET /v1/tacacs-profiles", "POST /v1/tacacs-profiles", "PUT /v1/tacacs-profiles/{name}", "DELETE /v1/tacacs-profiles/{name}":
		return has("shell-profiles." + crudAction(r.Method))
	case "GET /v1/radius-profiles", "POST /v1/radius-profiles", "PUT /v1/radius-profiles/{name}", "DELETE /v1/radius-profiles/{name}":
		return has("authorization-profiles." + crudAction(r.Method))
	}
	return false
}

func crudAction(method string) string {
	switch method {
	case http.MethodGet:
		return "view"
	case http.MethodPost:
		return "create"
	case http.MethodPut:
		return "edit"
	case http.MethodDelete:
		return "delete"
	}
	return ""
}

func customLogRequest(r *http.Request, resource string) bool {
	q := r.URL.Query()
	if len(q["protocol"]) > 1 || len(q["kind"]) > 1 {
		return false
	}
	switch resource {
	case "authlog":
		return hasPermission(r, "authentication-log.view")
	case "sessions":
		return hasPermission(r, "active-sessions.view")
	case "acct":
		return q.Get("protocol") == "tacacs" && hasPermission(r, "tacacs-accounting.view")
	case "authzlog":
		switch q.Get("protocol") {
		case "radius":
			return hasPermission(r, "radius-authorization.view")
		case "", "tacacs":
			return hasPermission(r, "tacacs-authorization.view")
		}
	}
	return false
}
