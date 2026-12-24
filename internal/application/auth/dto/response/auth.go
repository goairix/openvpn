// Package response defines output DTOs for auth application use cases.
package response

import authmodel "github.com/goairix/openvpn/internal/domain/auth/model"

// IssuedSession carries the raw session token, CSRF token, and metadata to be set in HTTP cookies.
type IssuedSession struct {
	Token     string
	CSRF      string
	Realm     authmodel.SessionRealm
	UserID    string
	ExpiresIn int
}

// VerifyMFAChallengeResult reports the outcome of a TOTP login challenge verification.
type VerifyMFAChallengeResult struct {
	UserID               string
	ClearChallengeCookie bool
	UsedRecoveryCode     bool
}

// MFAStatusResponse reports the current user's 2FA enrollment status and policy requirements.
type MFAStatusResponse struct {
	Enabled                bool `json:"Enabled"`
	RecoveryCodesRemaining int  `json:"RecoveryCodesRemaining"`
	EncryptionConfigured   bool `json:"EncryptionConfigured"`
	RequiredByPolicy       bool `json:"RequiredByPolicy"`
}

// MFASetupResponse returns the newly generated Base32 secret and otpauth:// provisioning URI.
type MFASetupResponse struct {
	Secret     string `json:"Secret"`
	OTPAuthURI string `json:"OTPAuthURI"`
}

// MFARecoveryCodesResponse returns newly generated plaintext single-use recovery codes (shown once).
type MFARecoveryCodesResponse struct {
	RecoveryCodes []string `json:"RecoveryCodes"`
}

// SecurityPolicyResponse returns platform authentication hardening settings and readiness flags.
type SecurityPolicyResponse struct {
	Policy                authmodel.SecurityPolicy `json:"Policy"`
	MaxDevicesPerProtocol int                      `json:"MaxDevicesPerProtocol"`
	EncryptionConfigured  bool                     `json:"EncryptionConfigured"`
	SelfMFAEnabled        bool                     `json:"SelfMFAEnabled"`
}

// AuthProvidersResponse reports enabled login methods for the unauthenticated login page.
type AuthProvidersResponse struct {
	LDAPEnabled     bool   `json:"LDAPEnabled"`
	OIDCEnabled     bool   `json:"OIDCEnabled"`
	OIDCDisplayName string `json:"OIDCDisplayName"`
}

// OIDCConfigResponse returns sanitized OIDC configuration without exposing ClientSecret.
type OIDCConfigResponse struct {
	Config               authmodel.OIDCConfig `json:"Config"`
	HasClientSecret      bool                 `json:"HasClientSecret"`
	EncryptionConfigured bool                 `json:"EncryptionConfigured"`
}

// OIDCStartResult carries the authorization redirect URL and sealed single-use cookie value.
type OIDCStartResult struct {
	AuthURL        string
	SealedTxCookie string
	MaxAgeSeconds  int
	Realm          authmodel.SessionRealm
}

// OIDCCallbackResult carries the post-callback redirect path and optional session or MFA challenge token.
type OIDCCallbackResult struct {
	RedirectURL        string
	Realm              authmodel.SessionRealm
	ErrorCode          string
	MFAChallengeToken  string
	MFAChallengeMaxAge int
	IssuedSession      *IssuedSession
}
