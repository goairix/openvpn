package auth

import (
	"context"
	"encoding/json"
	"errors"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
)

// AuditRecorder appends read-side auth audit events (e.g. mfa.enable, oidc.login).
type AuditRecorder interface {
	Record(ctx context.Context, actor, action string) error
}

// AuthSettingsRepository reads and updates global authentication policy and OIDC settings via PolicyCommitter.
type AuthSettingsRepository struct {
	committer   *uow.PolicyCommitter
	recorder    AuditRecorder
	defaultLDAP directory.LDAP
}

var _ authrepo.AuthSettingsRepository = (*AuthSettingsRepository)(nil)

// NewAuthSettingsRepository creates an AuthSettingsRepository backed by committer and recorder.
func NewAuthSettingsRepository(
	committer *uow.PolicyCommitter,
	recorder AuditRecorder,
	defaultLDAP directory.LDAP,
) *AuthSettingsRepository {
	return &AuthSettingsRepository{
		committer:   committer,
		recorder:    recorder,
		defaultLDAP: defaultLDAP,
	}
}

func (r *AuthSettingsRepository) ReadSettings(ctx context.Context) (authrepo.AuthSettingsSnapshot, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return authrepo.AuthSettingsSnapshot{}, err
	}
	ldapCfg := r.defaultLDAP
	if len(state.LDAPConfiguration) > 0 {
		ldapCfg = directory.LDAP{}
		_ = json.Unmarshal(state.LDAPConfiguration, &ldapCfg)
	}
	var oidcCfg *authmodel.OIDCConfig
	if state.OIDC != nil {
		c := authmodel.OIDCConfig{
			Enabled:               state.OIDC.Enabled,
			DisplayName:           state.OIDC.DisplayName,
			IssuerURL:             state.OIDC.IssuerURL,
			ClientID:              state.OIDC.ClientID,
			EncryptedClientSecret: state.OIDC.EncryptedClientSecret,
			RedirectURL:           state.OIDC.RedirectURL,
			Scopes:                append([]string(nil), state.OIDC.Scopes...),
			UsernameClaim:         state.OIDC.UsernameClaim,
			AllowedSources:        append([]string(nil), state.OIDC.AllowedSources...),
		}
		oidcCfg = &c
	}
	return authrepo.AuthSettingsSnapshot{
		SecurityPolicy: authmodel.SecurityPolicy{
			RequireAdminMFA:      state.SecurityPolicy.RequireAdminMFA,
			DataPlaneReAuthHours: state.SecurityPolicy.DataPlaneReAuthHours,
			StepUpTTLHours:       state.SecurityPolicy.StepUpTTLHours,
			StepUpRequireMFA:     state.SecurityPolicy.StepUpRequireMFA,
		},
		MaxDevicesPerProtocol: state.MaxDevicesPerProtocol,
		OIDC:                  oidcCfg,
		LDAPConfigured:        ldapCfg.URL != "",
	}, nil
}

func (r *AuthSettingsRepository) SaveSecurityPolicy(
	ctx context.Context,
	patch authrepo.SecurityPolicyPatch,
) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("AuthSettingsRepository.SaveSecurityPolicy must be called inside WithinPolicyTx")
	}
	if patch.RequireAdminMFA != nil {
		state.SecurityPolicy.RequireAdminMFA = *patch.RequireAdminMFA
	}
	if patch.MaxDevicesPerProtocol != nil {
		state.MaxDevicesPerProtocol = *patch.MaxDevicesPerProtocol
	}
	if patch.DataPlaneReAuthHours != nil {
		state.SecurityPolicy.DataPlaneReAuthHours = *patch.DataPlaneReAuthHours
	}
	if patch.StepUpTTLHours != nil {
		state.SecurityPolicy.StepUpTTLHours = *patch.StepUpTTLHours
	}
	if patch.StepUpRequireMFA != nil {
		state.SecurityPolicy.StepUpRequireMFA = *patch.StepUpRequireMFA
	}
	return nil
}

func (r *AuthSettingsRepository) SaveOIDCConfig(ctx context.Context, cfg authmodel.OIDCConfig) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("AuthSettingsRepository.SaveOIDCConfig must be called inside WithinPolicyTx")
	}
	stored := domain.OIDCConfig{
		Enabled:               cfg.Enabled,
		DisplayName:           cfg.DisplayName,
		IssuerURL:             cfg.IssuerURL,
		ClientID:              cfg.ClientID,
		EncryptedClientSecret: cfg.EncryptedClientSecret,
		RedirectURL:           cfg.RedirectURL,
		Scopes:                append([]string(nil), cfg.Scopes...),
		UsernameClaim:         cfg.UsernameClaim,
		AllowedSources:        append([]string(nil), cfg.AllowedSources...),
	}
	state.OIDC = &stored
	return nil
}

func (r *AuthSettingsRepository) ListOIDCUsers(ctx context.Context) ([]authmodel.OIDCUserCandidate, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]authmodel.OIDCUserCandidate, len(state.Users))
	for i, u := range state.Users {
		out[i] = authmodel.OIDCUserCandidate{
			ID:             u.ID,
			Username:       u.Username,
			Source:         u.Source,
			ExternalID:     u.ExternalID,
			Admin:          u.Admin,
			Enabled:        u.Enabled,
			SourceDisabled: u.SourceDisabled,
			Deleted:        u.Deleted,
			PasswordHash:   state.PasswordHashes[u.ID],
		}
	}
	return out, nil
}

func (r *AuthSettingsRepository) FindUserByID(ctx context.Context, userID string) (authmodel.OIDCUserCandidate, bool, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return authmodel.OIDCUserCandidate{}, false, err
	}
	for _, u := range state.Users {
		if u.ID == userID {
			return authmodel.OIDCUserCandidate{
				ID:             u.ID,
				Username:       u.Username,
				Source:         u.Source,
				ExternalID:     u.ExternalID,
				Admin:          u.Admin,
				Enabled:        u.Enabled,
				SourceDisabled: u.SourceDisabled,
				Deleted:        u.Deleted,
				PasswordHash:   state.PasswordHashes[u.ID],
			}, true, nil
		}
	}
	return authmodel.OIDCUserCandidate{}, false, nil
}

func (r *AuthSettingsRepository) RecordAudit(ctx context.Context, actor, action string) error {
	if r.recorder == nil {
		return nil
	}
	return r.recorder.Record(ctx, actor, action)
}
