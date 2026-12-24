// Package command defines input commands for auth application use cases (session, MFA, OIDC).
package command

import authmodel "github.com/goairix/openvpn/internal/domain/auth/model"

// VerifyMFAChallengeCommand verifies a TOTP code or recovery code against an active login MFA challenge.
type VerifyMFAChallengeCommand struct {
	ChallengeToken string
	Realm          authmodel.SessionRealm
	ClientIP       string
	Code           string
}

// DisableMFACommand verifies a TOTP/recovery code before removing the user's 2FA enrollment.
type DisableMFACommand struct {
	UserID   string
	IsAdmin  bool
	ClientIP string
	Code     string
}

// RotateRecoveryCodesCommand verifies a fresh TOTP code before replacing recovery codes.
type RotateRecoveryCodesCommand struct {
	UserID   string
	ClientIP string
	Code     string
}

// SaveSecurityPolicyCommand updates platform-wide authentication hardening rules.
type SaveSecurityPolicyCommand struct {
	RequireAdminMFA       *bool `json:"RequireAdminMFA"`
	MaxDevicesPerProtocol *int  `json:"MaxDevicesPerProtocol"`
	DataPlaneReAuthHours  *int  `json:"DataPlaneReAuthHours"`
	StepUpTTLHours        *int  `json:"StepUpTTLHours"`
	StepUpRequireMFA      *bool `json:"StepUpRequireMFA"`
}

// OIDCConfigInput represents OIDC settings submitted by a super administrator.
type OIDCConfigInput struct {
	Enabled        bool     `json:"Enabled"`
	DisplayName    string   `json:"DisplayName"`
	IssuerURL      string   `json:"IssuerURL"`
	ClientID       string   `json:"ClientID"`
	ClientSecret   string   `json:"ClientSecret"`
	RedirectURL    string   `json:"RedirectURL"`
	Scopes         []string `json:"Scopes"`
	UsernameClaim  string   `json:"UsernameClaim"`
	AllowedSources []string `json:"AllowedSources"`
}

// OIDCCallbackCommand carries browser callback parameters and the sealed transaction cookie value.
type OIDCCallbackCommand struct {
	SealedTxCookie string
	QueryState     string
	Code           string
	ClientIP       string
}
