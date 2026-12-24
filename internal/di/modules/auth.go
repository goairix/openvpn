package modules

import (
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

// AuthModuleSet wires session, MFA, OIDC, and login flow services and HTTP handlers.
var AuthModuleSet = wire.NewSet(
	ProvideSessionRepository,
	authapp.NewSessionService,
	ProvideMFARepository,
	ProvideAuthSettingsRepository,
	ProvideTOTPProvider,
	ProvideOIDCProvider,
	ProvideMFAPolicyService,
	authapp.NewMFAService,
	ProvideMFAHandler,
	authapp.NewOIDCService,
	ProvideOIDCHandler,
	ProvideAuthFlowService,
	ProvideSessionAuthenticator,
	ProvideSessionHandler,
)
