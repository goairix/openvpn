package middleware

import (
	"net/http"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

// PersonalRoute reports whether pattern is a self-service personal portal endpoint.
func PersonalRoute(pattern string) bool {
	switch pattern {
	case "GET /api/session", "DELETE /api/session",
		"GET /api/me", "GET /api/me/gateways", "GET /api/me/ztna/apps", "GET /api/me/tunnels", "GET /api/me/tunnels/{id}/forward", "GET /api/me/proxy", "GET /api/me/devices", "POST /api/me/devices", "DELETE /api/me/devices/{id}",
		"GET /api/me/requestable", "GET /api/me/access-requests", "POST /api/me/access-requests", "POST /api/me/access-requests/{id}/cancel",
		"GET /api/me/approvals", "POST /api/me/approvals/{id}/decide",
		"GET /api/me/reviews", "POST /api/me/reviews/{itemId}/decide",
		"GET /api/me/stepup", "POST /api/me/stepup/verify", "DELETE /api/me/stepup",
		"GET /api/me/tokens", "POST /api/me/tokens", "DELETE /api/me/tokens/{id}",
		"GET /api/me/webauthn/credentials", "POST /api/me/webauthn/register/begin", "POST /api/me/webauthn/register/finish", "DELETE /api/me/webauthn/credentials/{id}",
		"PUT /api/me/password",
		"GET /api/me/mfa", "POST /api/me/mfa/setup", "POST /api/me/mfa/confirm", "POST /api/me/mfa/disable", "POST /api/me/mfa/recovery-codes",
		"POST /api/me/profile", "POST /api/me/wireguard/profile", "DELETE /api/me/wireguard/profile",
		"POST /api/me/ipsec/profile":
		return true
	default:
		return false
	}
}

// PersonalSyncRoute restricts personal_sync CLI bearer tokens to non-destructive profile/device sync routes only.
func PersonalSyncRoute(pattern string) bool {
	switch pattern {
	case "GET /api/session",
		"GET /api/me",
		"GET /api/me/gateways",
		"GET /api/me/devices",
		"POST /api/me/devices",
		"POST /api/me/profile",
		"POST /api/me/wireguard/profile",
		"GET /api/me/stepup",
		"GET /api/me/tunnels",
		"GET /api/me/tunnels/{id}/forward",
		"GET /api/me/proxy":
		return true
	default:
		return false
	}
}

// ReadOnlyAllowedRoute reports whether a read-only Service Account token may invoke the route.
// All GET/HEAD routes (still governed by module RBAC) plus side-effect-free simulation/preview POST routes
// are allowed; every mutating POST/PUT/PATCH/DELETE endpoint is blocked.
func ReadOnlyAllowedRoute(method, pattern string) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return true
	}
	switch pattern {
	case "POST /api/policy/simulate", "POST /api/config/preview", "POST /api/edge/sni-mux/test", "POST /api/sdwan/pbr/simulate":
		return true
	default:
		return false
	}
}

// Permitted enforces default-deny module RBAC for every authenticated API route.
func Permitted(user idmodel.User, pattern string) bool {
	if PersonalRoute(pattern) {
		return true
	}
	switch pattern {
	case "GET /api/state", "GET /api/openapi.json":
		return user.Admin
	case "GET /api/overview":
		return user.Admin && (user.IsSuperAdmin() || len(user.Modules) > 0)
	case "PUT /api/users/{id}/modules", "DELETE /api/users/{id}/mfa",
		"GET /api/auth/oidc", "PUT /api/auth/oidc", "POST /api/auth/oidc/test",
		"GET /api/security/policy", "PUT /api/security/policy",
		"GET /api/security/geoip/status", "PUT /api/security/geoip", "POST /api/security/geoip/lookup",
		"GET /api/flow-audit/config", "PUT /api/flow-audit/config",
		"GET /api/dns-proxy/config", "PUT /api/dns-proxy/config",
		"GET /api/exit-node/config", "PUT /api/exit-node/config",
		"GET /api/edge/tunnels/policy", "PUT /api/edge/tunnels/policy",
		"GET /api/anomalies/policy", "PUT /api/anomalies/policy",
		"GET /api/gateways", "POST /api/gateways", "PUT /api/gateways/{id}", "DELETE /api/gateways/{id}",
		"POST /api/gateways/{id}/bundle", "POST /api/gateways/{id}/test", "POST /api/gateways/{id}/publish",
		"POST /api/gateway-groups", "PUT /api/gateway-groups/{id}", "DELETE /api/gateway-groups/{id}",
		"GET /api/backups/config", "PUT /api/backups/config", "GET /api/backups", "POST /api/backups",
		"GET /api/backups/{id}/download", "DELETE /api/backups/{id}",
		"GET /api/tokens", "POST /api/tokens", "POST /api/tokens/{id}/rotate", "DELETE /api/tokens/{id}",
		"GET /api/syslog", "PUT /api/syslog", "POST /api/syslog/test",
		"GET /api/service-logs", "GET /api/service-logs/download",
		"GET /api/scim/config", "PUT /api/scim/config", "POST /api/scim/token/rotate",
		"GET /api/alerts", "PUT /api/alerts", "POST /api/alerts/test":
		return user.IsSuperAdmin()
	case "GET /api/sites", "POST /api/sites", "PUT /api/sites/{id}", "DELETE /api/sites/{id}",
		"POST /api/sites/{id}/profile", "DELETE /api/sites/{id}/profile",
		"GET /api/sites/ha", "POST /api/sites/ha/{groupId}/switch", "PUT /api/sites/ha/config",
		"GET /api/site-routes", "POST /api/site-routes", "PUT /api/site-routes/{id}", "DELETE /api/site-routes/{id}",
		"GET /api/edge/connectors", "POST /api/edge/connectors", "DELETE /api/edge/connectors/{id}", "POST /api/edge/connectors/{id}/rotate",
		"GET /api/edge/tunnel-services", "POST /api/edge/tunnel-services", "PUT /api/edge/tunnel-services/{id}", "DELETE /api/edge/tunnel-services/{id}":
		return user.Can(idmodel.ModuleSites)
	case "GET /api/wireguard", "PUT /api/wireguard", "POST /api/wireguard/psk/rotate":
		return user.Can(idmodel.ModuleWireGuard)
	case "GET /api/wireguard/peers", "GET /api/sessions", "GET /api/sessions/history", "POST /api/sessions/disconnect":
		return user.Can(idmodel.ModuleSessions)
	case "GET /api/flow-logs", "GET /api/flow-logs/export", "GET /api/dns-logs", "GET /api/anomalies":
		return user.Can(idmodel.ModuleSessions) || user.Can(idmodel.ModuleAudit)
	case "GET /api/edge/access-logs", "GET /api/sdwan/sla/quality", "GET /api/sdwan/sla/events":
		return user.Can(idmodel.ModuleSessions) || user.Can(idmodel.ModuleAudit) || user.Can(idmodel.ModuleVPN)
	case "POST /api/anomalies/{id}/resolve":
		return user.Can(idmodel.ModuleSessions) || user.Can(idmodel.ModuleAccounts)
	case "GET /api/diagnostics", "GET /api/sdwan/topology":
		return user.Can(idmodel.ModuleSessions) || user.Can(idmodel.ModuleVPN)
	case "DELETE /api/users/{id}/stepup":
		return user.Can(idmodel.ModuleAccounts) || user.Can(idmodel.ModuleSessions)
	case "POST /api/users", "PATCH /api/users/{id}", "GET /api/users/{id}", "DELETE /api/users/{id}",
		"DELETE /api/users/{id}/devices/{deviceId}", "PUT /api/users/{id}/password":
		return user.Can(idmodel.ModuleAccounts)
	case "PUT /api/users/{id}/resources":
		return user.Can(idmodel.ModuleAccounts) && user.Can(idmodel.ModuleResources)
	case "POST /api/resources", "PUT /api/resources/{id}", "DELETE /api/resources/{id}",
		"GET /api/fqdn/config", "PUT /api/fqdn/config", "GET /api/fqdn/resolutions", "POST /api/fqdn/refresh",
		"GET /api/resource-groups", "POST /api/resource-groups", "PUT /api/resource-groups/{id}", "DELETE /api/resource-groups/{id}",
		"GET /api/access-templates", "POST /api/access-templates", "PUT /api/access-templates/{id}", "DELETE /api/access-templates/{id}",
		"POST /api/access-templates/{id}/apply",
		"GET /api/access-requests", "POST /api/access-requests/{id}/decide",
		"GET /api/reviews/campaigns", "POST /api/reviews/campaigns", "GET /api/reviews/campaigns/{id}",
		"POST /api/reviews/campaigns/{id}/cancel", "POST /api/reviews/items/{itemId}/decide",
		"POST /api/grants", "DELETE /api/grants", "POST /api/policy/simulate",
		"GET /api/ztna/apps", "POST /api/ztna/apps", "PUT /api/ztna/apps/{id}", "DELETE /api/ztna/apps/{id}":
		return user.Can(idmodel.ModuleResources)
	case "GET /api/reviews/campaigns/{id}/export":
		return user.Can(idmodel.ModuleResources) || user.Can(idmodel.ModuleAudit)
	case "GET /api/directory", "PUT /api/directory", "POST /api/directory/test", "POST /api/directory/sync",
		"GET /api/directory/cloud", "PUT /api/directory/cloud", "POST /api/directory/cloud/test", "POST /api/directory/cloud/{id}/sync":
		return user.Can(idmodel.ModuleDirectory)
	case "GET /api/audit", "GET /api/audit/export":
		return user.Can(idmodel.ModuleAudit)
	case "POST /api/config/preview", "PUT /api/config", "GET /api/qos", "PUT /api/qos", "GET /api/ipsec", "PUT /api/ipsec",
		"GET /api/edge/sni-mux", "PUT /api/edge/sni-mux", "POST /api/edge/sni-mux/test",
		"GET /api/edge/sni-routes", "POST /api/edge/sni-routes", "PUT /api/edge/sni-routes/{id}", "DELETE /api/edge/sni-routes/{id}",
		"GET /api/edge/proxy/config", "PUT /api/edge/proxy/config",
		"GET /api/sdwan/mesh", "PUT /api/sdwan/mesh",
		"GET /api/sdwan/exits", "POST /api/sdwan/exits", "PUT /api/sdwan/exits/{id}", "DELETE /api/sdwan/exits/{id}",
		"GET /api/sdwan/pbr-rules", "POST /api/sdwan/pbr-rules", "PUT /api/sdwan/pbr-rules/{id}", "DELETE /api/sdwan/pbr-rules/{id}",
		"POST /api/sdwan/pbr/simulate",
		"GET /api/sdwan/sla/policy", "PUT /api/sdwan/sla/policy", "POST /api/sdwan/sla/failover":
		return user.Can(idmodel.ModuleVPN)
	case "POST /api/publish":
		return user.Can(idmodel.ModuleSites) || user.Can(idmodel.ModuleResources) ||
			user.Can(idmodel.ModuleAccounts) || user.Can(idmodel.ModuleDirectory) ||
			user.Can(idmodel.ModuleVPN) || user.Can(idmodel.ModuleWireGuard)
	default:
		return false
	}
}

// MutationLockExempt reports whether a non-GET route manages its own locking or performs read-only/network probes.
func MutationLockExempt(pattern string) bool {
	switch pattern {
	case "POST /api/directory/sync",
		"POST /api/directory/test",
		"POST /api/directory/cloud/test",
		"POST /api/directory/cloud/{id}/sync",
		"POST /api/auth/oidc/test",
		"POST /api/alerts/test",
		"POST /api/policy/simulate",
		"POST /api/fqdn/refresh",
		"POST /api/gateways/{id}/test",
		"POST /api/syslog/test",
		"POST /api/config/preview",
		"POST /api/edge/sni-mux/test",
		"POST /api/sdwan/pbr/simulate":
		return true
	default:
		return false
	}
}

// PasswordChangeExempt reports routes allowed while MustChangePassword is true.
func PasswordChangeExempt(pattern string) bool {
	switch pattern {
	case "GET /api/session", "DELETE /api/session", "PUT /api/me/password":
		return true
	default:
		return false
	}
}

// MFASetupExempt reports routes allowed while an administrator is required to enroll TOTP MFA.
func MFASetupExempt(pattern string) bool {
	switch pattern {
	case "GET /api/session", "DELETE /api/session", "PUT /api/me/password",
		"GET /api/me/mfa", "POST /api/me/mfa/setup", "POST /api/me/mfa/confirm":
		return true
	default:
		return false
	}
}
