package repository

import (
	"context"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// AuthSettingsSnapshot holds platform authentication settings read from persistent state.
type AuthSettingsSnapshot struct {
	SecurityPolicy        authmodel.SecurityPolicy
	MaxDevicesPerProtocol int
	OIDC                  *authmodel.OIDCConfig
	LDAPConfigured        bool
}

// SecurityPolicyPatch carries optional fields to update on SecurityPolicy and MaxDevicesPerProtocol.
type SecurityPolicyPatch struct {
	RequireAdminMFA       *bool
	MaxDevicesPerProtocol *int
	DataPlaneReAuthHours  *int
	StepUpTTLHours        *int
	StepUpRequireMFA      *bool
}

// AuthSettingsRepository reads and updates global security policy, OIDC config, and user candidates for auth flows.
type AuthSettingsRepository interface {
	ReadSettings(ctx context.Context) (AuthSettingsSnapshot, error)
	SaveSecurityPolicy(ctx context.Context, patch SecurityPolicyPatch) error
	SaveOIDCConfig(ctx context.Context, cfg authmodel.OIDCConfig) error
	ListOIDCUsers(ctx context.Context) ([]authmodel.OIDCUserCandidate, error)
	FindUserByID(ctx context.Context, userID string) (authmodel.OIDCUserCandidate, bool, error)
	RecordAudit(ctx context.Context, actor, action string) error
}
