// Package model defines domain models for sessions, MFA, OIDC, and authentication security policy.
package model

import "time"

// SessionRealm binds a login token to its portal independently of the user's administrative role.
type SessionRealm string

const (
	// RealmPersonal restricts the session to self-service VPN and account endpoints.
	RealmPersonal SessionRealm = "personal"
	// RealmAdmin permits management endpoints subject to live role and module checks.
	RealmAdmin SessionRealm = "admin"
)

// Valid reports whether r is a recognized login realm.
func (r SessionRealm) Valid() bool {
	return r == RealmPersonal || r == RealmAdmin
}

// CookieName returns the portal-scoped HTTP cookie name for r.
func (r SessionRealm) CookieName() string {
	if r == RealmPersonal {
		return "openvpn_personal"
	}
	return "openvpn_admin"
}

// HomePath returns the browser redirect landing path for r.
func (r SessionRealm) HomePath() string {
	if r == RealmAdmin {
		return "/admin"
	}
	return "/"
}

// SessionRecord stores a hashed login session persisted independently of process memory.
type SessionRecord struct {
	TokenHash    string
	Realm        SessionRealm
	UserID       string
	PasswordHash string
	CSRF         string
	ExpiresAt    time.Time
	CreatedAt    time.Time
}
