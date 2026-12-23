package admin

import "net/http"

// sessionRealm binds a token to its login portal, independently of the account's role.
type sessionRealm string

const (
	personalRealm sessionRealm = "personal" // Personal sessions may only access their own VPN and login state.
	adminRealm    sessionRealm = "admin"    // Management sessions still require the current role/module permissions.
)

func requestRealm(r *http.Request) sessionRealm {
	realm := sessionRealm(r.Header.Get("X-Session-Realm"))
	if realm == "" {
		return adminRealm // Preserve the existing management API for callers without a portal header.
	}
	return realm
}

func (realm sessionRealm) cookieName() string {
	if realm == personalRealm {
		return "openvpn_personal"
	}
	return "openvpn_admin"
}

func personalRoute(pattern string) bool {
	switch pattern {
	case "GET /api/session", "DELETE /api/session", "GET /api/me", "GET /api/me/devices", "POST /api/me/devices", "DELETE /api/me/devices/{id}", "PUT /api/me/password",
		"GET /api/me/mfa", "POST /api/me/mfa/setup", "POST /api/me/mfa/confirm", "POST /api/me/mfa/disable", "POST /api/me/mfa/recovery-codes",
		"POST /api/me/profile", "POST /api/me/wireguard/profile", "DELETE /api/me/wireguard/profile":
		return true
	default:
		return false
	}
}
