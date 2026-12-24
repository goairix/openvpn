package modules

import (
	"context"

	"github.com/google/wire"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	"github.com/goairix/openvpn/internal/di/provider"
	authport "github.com/goairix/openvpn/internal/domain/auth/port"
	authrepoContract "github.com/goairix/openvpn/internal/domain/auth/repository"
	authsvc "github.com/goairix/openvpn/internal/domain/auth/service"
	idport "github.com/goairix/openvpn/internal/domain/identity/port"
	idrepoContract "github.com/goairix/openvpn/internal/domain/identity/repository"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	authadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/auth"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/policy"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// ProvideSessionRepository binds the SQL store to auth SessionRepository.
func ProvideSessionRepository(db *store.Store) authrepoContract.SessionRepository {
	return authrepo.NewSessionRepository(db)
}

// ProvideMFARepository binds the SQL store to auth MFARepository.
func ProvideMFARepository(db *store.Store) authrepoContract.MFARepository {
	return authrepo.NewMFARepository(db)
}

// ProvideStepUpRepository binds the SQL store to auth StepUpRepository.
func ProvideStepUpRepository(db *store.Store) authrepoContract.StepUpRepository {
	return authrepo.NewStepUpRepository(db)
}

// ProvideAPITokenRepository binds the SQL store to auth APITokenRepository.
func ProvideAPITokenRepository(db *store.Store) authrepoContract.APITokenRepository {
	return authrepo.NewAPITokenRepository(db)
}

type apiTokenAuditAdapter struct{ mgmt *legacyapp.Service }

func (a apiTokenAuditAdapter) RecordAudit(ctx context.Context, actor, action string) error {
	return a.mgmt.Record(ctx, actor, action)
}

// ProvideAPITokenService constructs the Service Account and Personal CLI Sync token service.
func ProvideAPITokenService(
	repo authrepoContract.APITokenRepository,
	users idrepoContract.UserRepository,
	mgmt *legacyapp.Service,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *authapp.APITokenService {
	return authapp.NewAPITokenService(repo, users, apiTokenAuditAdapter{mgmt: mgmt}, ids, clock)
}

// ProvideBearerAuthenticator binds APITokenService to middleware.BearerAuthenticator.
func ProvideBearerAuthenticator(svc *authapp.APITokenService) middleware.BearerAuthenticator {
	return svc
}

// ProvideWebAuthnRepository binds the SQL store to auth WebAuthnRepository.
func ProvideWebAuthnRepository(db *store.Store) authrepoContract.WebAuthnRepository {
	return authrepo.NewWebAuthnRepository(db)
}

// ProvideWebAuthnVerifier constructs the pure-Go WebAuthn Level 2 cryptographic verifier.
func ProvideWebAuthnVerifier() authport.WebAuthnVerifier {
	return authadapter.NewWebAuthnAdapter()
}

// ProvideWebAuthnService constructs the Passkeys / FIDO2 registration and passwordless login service.
func ProvideWebAuthnService(
	repo authrepoContract.WebAuthnRepository,
	users idrepoContract.UserRepository,
	verifier authport.WebAuthnVerifier,
	flow *authapp.AuthFlowService,
	limiter *authsvc.LoginGuard,
	mgmt *legacyapp.Service,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *authapp.WebAuthnService {
	return authapp.NewWebAuthnService(repo, users, verifier, flow, limiter, apiTokenAuditAdapter{mgmt: mgmt}, ids, clock)
}

// ProvideWebAuthnHandler constructs the WebAuthn HTTP handler.
func ProvideWebAuthnHandler(
	svc *authapp.WebAuthnService,
	sessionHandler *authhandler.SessionHandler,
	trusted provider.TrustedProxies,
) *authhandler.WebAuthnHandler {
	return authhandler.NewWebAuthnHandler(svc, sessionHandler, trusted)
}

// ProvideStepUpService constructs the data-plane Step-Up re-authentication service.
func ProvideStepUpService(
	repo authrepoContract.StepUpRepository,
	mfa authrepoContract.MFARepository,
	settings authrepoContract.AuthSettingsRepository,
	users idrepoContract.UserRepository,
	totp authport.TOTPProvider,
	hasher idport.PasswordHasher,
	guard *authsvc.LoginGuard,
	accessCtrl *idsvc.AccessControlService,
	cipher sharedport.SecretCipher,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
	committer *uow.PolicyCommitter,
	mgmt *legacyapp.Service,
) *authapp.StepUpService {
	countRes := func(ctx context.Context, userID string, globalRequired bool) (int, error) {
		state, err := committer.ReadState(ctx)
		if err != nil {
			return 0, err
		}
		user := state.User(userID)
		resources, err := policy.UserResources(state, user)
		if err != nil {
			return 0, err
		}
		if globalRequired {
			return len(resources), nil
		}
		count := 0
		for _, r := range resources {
			if state.ResourceMetadata[r.ID].RequireStepUp {
				count++
				continue
			}
			for _, g := range state.ResourceGroups {
				if !g.RequireStepUp {
					continue
				}
				for _, member := range g.ResourceIDs {
					if member == r.ID {
						count++
						break
					}
				}
			}
		}
		return count, nil
	}
	syncPolicy := func(ctx context.Context, actor, reason string) error {
		_, _, err := mgmt.SyncDynamicPolicy(ctx, actor, reason)
		return err
	}
	return authapp.NewStepUpService(repo, mfa, settings, users, totp, hasher, guard, accessCtrl, cipher, ids, clock, countRes, syncPolicy)
}

// ProvideAuthSettingsRepository binds PolicyCommitter and default LDAP config to AuthSettingsRepository.
func ProvideAuthSettingsRepository(
	committer *uow.PolicyCommitter,
	mgmt *legacyapp.Service,
	defaultLDAP provider.DefaultLDAPConfig,
) authrepoContract.AuthSettingsRepository {
	return authrepo.NewAuthSettingsRepository(committer, mgmt, defaultLDAP.Config)
}

// ProvideTOTPProvider constructs the RFC 6238 TOTP infrastructure adapter.
func ProvideTOTPProvider() authport.TOTPProvider {
	return authadapter.NewTOTPAdapter()
}

// ProvideOIDCProvider constructs the OIDC HTTP infrastructure adapter.
func ProvideOIDCProvider(client *auth.OIDCClient) authport.OIDCProvider {
	return authadapter.NewOIDCAdapter(client)
}

// ProvideMFAPolicyService constructs the pure MFA/OIDC policy domain service.
func ProvideMFAPolicyService() *authsvc.MFAPolicyService {
	return authsvc.NewMFAPolicyService()
}

// ProvideMFAHandler constructs the MFA HTTP handler.
func ProvideMFAHandler(svc *authapp.MFAService, secureCookie provider.SecureCookieFlag) *authhandler.MFAHandler {
	return authhandler.NewMFAHandler(svc, bool(secureCookie))
}

// ProvideOIDCHandler constructs the OIDC HTTP handler.
func ProvideOIDCHandler(
	svc *authapp.OIDCService,
	mfaHandler *authhandler.MFAHandler,
	secureCookie provider.SecureCookieFlag,
) *authhandler.OIDCHandler {
	return authhandler.NewOIDCHandler(svc, mfaHandler, bool(secureCookie))
}

// ProvideAuthFlowService constructs the unified login, session inspection, and password change service.
func ProvideAuthFlowService(
	users idrepoContract.UserRepository,
	settings authrepoContract.AuthSettingsRepository,
	uow sharedport.PolicyUnitOfWork,
	sessions *authapp.SessionService,
	mfa *authapp.MFAService,
	limiter *authsvc.LoginGuard,
	pwPolicy *idsvc.PasswordPolicyService,
	hasher idport.PasswordHasher,
	dirSvc *idapp.DirectoryService,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *authapp.AuthFlowService {
	return authapp.NewAuthFlowService(users, settings, uow, sessions, mfa, limiter, pwPolicy, hasher, dirSvc, ids, clock)
}

// ProvideSessionAuthenticator binds AuthFlowService to middleware.SessionAuthenticator.
func ProvideSessionAuthenticator(flow *authapp.AuthFlowService) middleware.SessionAuthenticator {
	return flow
}

// ProvideSessionHandler constructs the login/logout/session HTTP handler.
func ProvideSessionHandler(
	flow *authapp.AuthFlowService,
	mfaHandler *authhandler.MFAHandler,
	secureCookie provider.SecureCookieFlag,
	trusted provider.TrustedProxies,
) *authhandler.SessionHandler {
	return authhandler.NewSessionHandler(flow, mfaHandler, bool(secureCookie), trusted)
}

// AuthModuleSet wires session, MFA, OIDC, API tokens, and login flow services and HTTP handlers.
var AuthModuleSet = wire.NewSet(
	ProvideSessionRepository,
	authapp.NewSessionService,
	ProvideMFARepository,
	ProvideStepUpRepository,
	ProvideAPITokenRepository,
	ProvideAPITokenService,
	ProvideBearerAuthenticator,
	authhandler.NewAPITokenHandler,
	ProvideWebAuthnRepository,
	ProvideWebAuthnVerifier,
	ProvideWebAuthnService,
	ProvideWebAuthnHandler,
	ProvideAuthSettingsRepository,
	ProvideTOTPProvider,
	ProvideOIDCProvider,
	ProvideMFAPolicyService,
	authapp.NewMFAService,
	ProvideMFAHandler,
	ProvideStepUpService,
	authhandler.NewStepUpHandler,
	authapp.NewOIDCService,
	ProvideOIDCHandler,
	ProvideAuthFlowService,
	ProvideSessionAuthenticator,
	ProvideSessionHandler,
)
