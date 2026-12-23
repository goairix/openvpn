package admin

import (
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/notify"
)

// Explicit route mapping defaults to deny so new endpoints cannot silently inherit full admin access.
func permitted(user domain.User, pattern string) bool {
	if personalRoute(pattern) {
		return true
	}
	switch pattern {
	case "GET /api/state":
		return user.Admin
	case "PUT /api/users/{id}/modules", "DELETE /api/users/{id}/mfa",
		"GET /api/auth/oidc", "PUT /api/auth/oidc", "POST /api/auth/oidc/test",
		"GET /api/security/policy", "PUT /api/security/policy",
		"GET /api/alerts", "PUT /api/alerts", "POST /api/alerts/test":
		return user.IsSuperAdmin()
	case "GET /api/sites", "POST /api/sites", "PUT /api/sites/{id}", "DELETE /api/sites/{id}", "POST /api/sites/{id}/profile", "DELETE /api/sites/{id}/profile":
		return user.Can(domain.ModuleSites)
	case "GET /api/wireguard", "PUT /api/wireguard":
		return user.Can(domain.ModuleWireGuard)
	case "GET /api/wireguard/peers", "GET /api/sessions", "GET /api/sessions/history", "POST /api/sessions/disconnect":
		return user.Can(domain.ModuleSessions)
	case "GET /api/diagnostics":
		return user.Can(domain.ModuleSessions) || user.Can(domain.ModuleVPN)
	case "POST /api/users", "PATCH /api/users/{id}", "GET /api/users/{id}", "DELETE /api/users/{id}", "DELETE /api/users/{id}/devices/{deviceId}", "PUT /api/users/{id}/password":
		return user.Can(domain.ModuleAccounts)
	case "PUT /api/users/{id}/resources":
		return user.Can(domain.ModuleAccounts) && user.Can(domain.ModuleResources)
	case "POST /api/resources", "PUT /api/resources/{id}", "DELETE /api/resources/{id}", "POST /api/grants", "DELETE /api/grants", "POST /api/policy/simulate":
		return user.Can(domain.ModuleResources)
	case "GET /api/directory", "PUT /api/directory", "POST /api/directory/test", "POST /api/directory/sync":
		return user.Can(domain.ModuleDirectory)
	case "GET /api/audit", "GET /api/audit/export":
		return user.Can(domain.ModuleAudit)
	case "POST /api/config/preview", "PUT /api/config":
		return user.Can(domain.ModuleVPN)
	case "POST /api/publish":
		return user.Can(domain.ModuleSites) || user.Can(domain.ModuleResources) || user.Can(domain.ModuleAccounts) || user.Can(domain.ModuleDirectory) || user.Can(domain.ModuleVPN) || user.Can(domain.ModuleWireGuard)
	default:
		return false
	}
}
func (a *app) adminModules(w http.ResponseWriter, r *http.Request) {
	var input struct{ Modules []domain.Module }
	if !decode(w, r, &input) {
		return
	}
	if err := a.options.DB.SetAdminModules(r.Context(), principal(r).ID, r.PathValue("id"), input.Modules); err != nil {
		fail(w, 400, err)
		return
	}
	a.emitAlert(r.Context(), notify.Message{
		Event:       domain.AlertAdminRoleChanged,
		Title:       "管理员模块权限变更",
		Body:        "操作人：" + principal(r).Username + "；目标账号：" + r.PathValue("id"),
		Fingerprint: "modules-" + r.PathValue("id"),
	})
	write(w, 200, struct{}{})
}

// managementView only exposes data required by granted modules. Resource selectors need names,
// not account status, administrator permissions, credential bindings or authentication details.
func managementView(state domain.State, user domain.User) map[string]any {
	data := make(map[string]any)
	if user.Can(domain.ModuleAccounts) {
		users := make([]domain.User, 0)
		for _, u := range state.Users {
			if !u.Deleted {
				users = append(users, u)
			}
		}
		data["Users"] = users
	} else if user.Can(domain.ModuleResources) {
		users := make([]map[string]string, 0)
		for _, u := range state.Users {
			if !u.Deleted {
				users = append(users, map[string]string{"ID": u.ID, "Username": u.Username, "DisplayName": u.DisplayName})
			}
		}
		data["Users"] = users
	}
	if user.Can(domain.ModuleAccounts) || user.Can(domain.ModuleResources) {
		data["DepartmentParents"], data["DepartmentNames"], data["Groups"] = state.DepartmentParents, state.DepartmentNames, state.Groups
	}
	if user.Can(domain.ModuleResources) {
		now := time.Now().UTC()
		activeGrants := make([]domain.Grant, 0, len(state.Grants))
		for _, g := range state.Grants {
			if !g.IsExpired(now) {
				activeGrants = append(activeGrants, g)
			}
		}
		data["Resources"], data["ResourceNames"], data["Grants"] = state.Resources, state.ResourceNames, activeGrants
		if len(state.ResourcePorts) > 0 {
			data["ResourcePorts"] = state.ResourcePorts
		}
		names := map[string]string{}
		options := make([]map[string]any, 0)
		for id, site := range state.Sites {
			if !site.Deleted {
				names[id] = site.Name
				options = append(options, map[string]any{"ID": id, "Name": site.Name, "Protocol": site.Protocol.Effective(), "AccessMode": site.AccessMode.Effective(), "TunnelAddress": site.TunnelAddress, "Enabled": site.Enabled})
			}
		}
		data["SiteNames"], data["ResourceSites"] = names, state.ResourceSites
		access := make(map[string]any)
		for id, prefixes := range state.Resources {
			site, ok := state.Sites[state.ResourceSites[id]]
			if !ok || len(site.Mappings) == 0 {
				continue
			}
			addresses := make([]string, 0, len(prefixes))
			for _, prefix := range prefixes {
				if address, err := site.AccessPrefix(prefix); err == nil {
					addresses = append(addresses, address.String())
				}
			}
			access[id] = addresses
		}
		data["ResourceAccessAddresses"] = access
		data["SiteOptions"] = options
	}
	if user.Can(domain.ModuleVPN) {
		data["Instance"] = state.Instance
	}
	if user.Can(domain.ModuleWireGuard) {
		data["WireGuard"] = state.WireGuard
	}
	if user.IsSuperAdmin() {
		data["Devices"] = state.Devices
	}
	return data
}
