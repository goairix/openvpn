package model

import (
	"time"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

// APITokenKind distinguishes module-scoped Service Account tokens from personal CLI sync tokens.
type APITokenKind string

const (
	// TokenKindServiceAccount is an administrator-issued automation token scoped to explicit ordinary modules (never SuperAdmin).
	TokenKindServiceAccount APITokenKind = "service_account"
	// TokenKindPersonalSync is a user-issued personal token restricted to self-service profile/device sync routes.
	TokenKindPersonalSync APITokenKind = "personal_sync"

	// ServiceAccountTokenPrefix identifies Service Account bearer tokens.
	ServiceAccountTokenPrefix = "gax_sa_"
	// PersonalSyncTokenPrefix identifies personal CLI sync bearer tokens.
	PersonalSyncTokenPrefix = "gax_me_"
)

// APIToken holds durable non-secret metadata for one API token (raw token is never stored).
type APIToken struct {
	ID          string           `json:"ID"`
	Kind        APITokenKind     `json:"Kind"`
	Name        string           `json:"Name"`
	OwnerUserID string           `json:"OwnerUserID,omitempty"`
	TokenPrefix string           `json:"TokenPrefix"`
	TokenHash   string           `json:"-"`
	Modules     []idmodel.Module `json:"Modules,omitempty"`
	// ReadOnly restricts a Service Account token to read-only queries and side-effect-free simulation/preview routes.
	ReadOnly   bool       `json:"ReadOnly,omitempty"`
	CreatedBy  string     `json:"CreatedBy"`
	CreatedAt  time.Time  `json:"CreatedAt"`
	ExpiresAt  *time.Time `json:"ExpiresAt,omitempty"`
	LastUsedAt *time.Time `json:"LastUsedAt,omitempty"`
	LastUsedIP string     `json:"LastUsedIP,omitempty"`
	RevokedAt  *time.Time `json:"RevokedAt,omitempty"`
}

// Active reports whether the token is neither revoked nor expired at now.
func (t APIToken) Active(now time.Time) bool {
	if t.RevokedAt != nil {
		return false
	}
	if t.ExpiresAt != nil && !now.Before(*t.ExpiresAt) {
		return false
	}
	return true
}

// IssuedAPIToken wraps an APIToken with the one-time plaintext bearer token returned only on create/rotate.
type IssuedAPIToken struct {
	Token  string   `json:"Token"`
	Record APIToken `json:"Record"`
}
