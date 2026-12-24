// Package admin serves the authenticated administration API and React assets.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/application"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/auth"
	"github.com/goairix/openvpn/internal/credential"
	"github.com/goairix/openvpn/internal/directory"
	"github.com/goairix/openvpn/internal/domain"
	authrepoContract "github.com/goairix/openvpn/internal/domain/auth/repository"
	authservice "github.com/goairix/openvpn/internal/domain/auth/service"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	netsvc "github.com/goairix/openvpn/internal/domain/network/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsservice "github.com/goairix/openvpn/internal/domain/observability/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/gateway"
	authadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/auth"
	credadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/credential"
	idadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/identity"
	netadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/network"
	obsadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/observability"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	netrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/network"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/instance"
	accesshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/access"
	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
	credhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/credential"
	idhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/identity"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
	obshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/observability"
	"github.com/goairix/openvpn/internal/notify"
	"github.com/goairix/openvpn/internal/publish"
	gatewayruntime "github.com/goairix/openvpn/internal/runtime/gateway"
	"github.com/goairix/openvpn/internal/runtime/vpn"
	"github.com/goairix/openvpn/internal/runtime/wireguard"
	"github.com/goairix/openvpn/internal/secretbox"
)

// ManagementStore is the application contract used by the administrator API.
type ManagementStore interface {
	SaveWireGuard(context.Context, string, domain.WireGuardConfig) error
	SaveSite(context.Context, string, domain.Site) (domain.Site, error)
	DeleteSite(context.Context, string, string) error
	UpdateAccount(context.Context, string, string, *bool, *bool) error
	SetAdminModules(context.Context, string, string, []domain.Module) error
	SetUserResources(context.Context, string, string, []string) error
	DeleteUser(context.Context, string, string) error
	State(context.Context) (domain.State, error)
	Latest(context.Context) (gateway.Snapshot, error)
	Audit(context.Context) ([]domain.Event, error)
	Record(context.Context, string, string) error
	Update(context.Context, string, string, func(*domain.State) error) error
	CreateAccount(context.Context, string, string, string, string) (domain.User, error)
	CreateAccountWithOptions(context.Context, string, string, string, string, bool) (domain.User, error)
	AuthenticateLocal(context.Context, string, string) (domain.User, error)
	ResetPassword(context.Context, string, string, string) error
	ResetPasswordWithOptions(context.Context, string, string, string, bool) error
	ChangeOwnPassword(context.Context, string, string, string) (string, error)
	ExpireGrants(context.Context, time.Time) (int, error)
}

// Options provides administration dependencies and deployment settings.
type Options struct {
	DB               ManagementStore
	Publisher        *publish.Publisher
	Devices          *credential.Service
	Directory        directory.LDAP
	ConfigBarrier    func(context.Context, bool) error
	ConfigReady      func(context.Context) error
	PublishConfig    func(context.Context, instance.Config) error
	DeviceCertExpiry func(context.Context, string) (time.Time, error)
	WireGuardPeers   func(context.Context) ([]wireguard.PeerStatus, error)
	Sessions         func(context.Context) ([]vpn.Session, error)
	Disconnect       func(context.Context, vpn.SessionTarget) error
	ReadConfig       func(context.Context) (*instance.Config, error)
	Diagnostics      func(context.Context) (gatewayruntime.Diagnostics, error)
	StaticDir        string
	SecureCookie     bool
	TrustedProxies   []netip.Prefix
	SessionStore     domain.SessionStore
	MFAStore         domain.MFAStore
	HistoryStore     domain.SessionHistoryStore
	OIDCClient       *auth.OIDCClient
	Notifier         *notify.Dispatcher
	SecretBox        *secretbox.Box
}

type session struct {
	realm        sessionRealm // Login portal; changing a cookie name must not change a token's authority.
	userID       string
	passwordHash string
	csrf         string
	expires      time.Time
}

type app struct {
	options               Options
	mux                   *http.ServeMux
	mu                    sync.Mutex
	mutation              sync.Mutex
	sessionService        *authapp.SessionService
	mfaService            *authapp.MFAService
	mfaHandler            *authhandler.MFAHandler
	oidcHandler           *authhandler.OIDCHandler
	grantService          *accessapp.GrantService
	resourceHandler       *accesshandler.ResourceHandler
	grantHandler          *accesshandler.GrantHandler
	simulateHandler       *accesshandler.SimulateHandler
	accountService        *idapp.AccountService
	accountHandler        *idhandler.AccountHandler
	directoryService      *idapp.DirectoryService
	directoryHandler      *idhandler.DirectoryHandler
	openVPNService        *netapp.OpenVPNConfigService
	openVPNHandler        *nethandler.OpenVPNHandler
	wireGuardHandler      *nethandler.WireGuardHandler
	siteHandler           *nethandler.SiteHandler
	deviceService         *credapp.DeviceService
	deviceHandler         *credhandler.DeviceHandler
	siteCredentialHandler *credhandler.SiteCredentialHandler
	auditHandler          *obshandler.AuditHandler
	alertService          *obsapp.AlertService
	alertHandler          *obshandler.AlertHandler
	historyMetricsService *obsapp.HistoryMetricsService
	historyMetricsHandler *obshandler.HistoryMetricsHandler
	notifier              *notify.Dispatcher
	last                  publish.Result
	limiter               *loginLimiter
}

// New constructs the protected API and static asset handler.
func New(options Options) *app {
	oidcClient := options.OIDCClient
	if oidcClient == nil {
		oidcClient = auth.NewOIDCClient(auth.NetGuardOptions{AllowPrivate: true})
	}
	notifier := options.Notifier
	if notifier == nil {
		notifier = notify.NewDispatcher(auth.NetGuardOptions{AllowPrivate: true})
	}
	historyStore := resolveHistoryStore(options)
	committer := uow.NewStateUpdaterCommitter(options.DB)
	cipher := sharedadapter.NewSecretCipher(options.SecretBox)
	clock := sharedadapter.NewSystemClock()
	ids := sharedadapter.NewCryptoIDGenerator()
	limiter := newLoginLimiter()

	sessSvc := authapp.NewSessionService(authrepo.NewSessionRepository(resolveSessionStore(options)), ids, clock)
	var mfaRepo authrepoContract.MFARepository
	if ms := resolveMFAStore(options); ms != nil {
		mfaRepo = authrepo.NewMFARepository(ms)
	}
	authSettingsRepo := authrepo.NewAuthSettingsRepository(committer, options.DB, options.Directory)
	authPolicySvc := authservice.NewMFAPolicyService()
	mfaSvc := authapp.NewMFAService(
		mfaRepo,
		authSettingsRepo,
		committer,
		authadapter.NewTOTPAdapter(),
		authPolicySvc,
		limiter,
		sessSvc,
		cipher,
		ids,
		clock,
	)
	mfaHandler := authhandler.NewMFAHandler(mfaSvc, options.SecureCookie)
	oidcSvc := authapp.NewOIDCService(
		authSettingsRepo,
		committer,
		authadapter.NewOIDCAdapter(oidcClient),
		authPolicySvc,
		sessSvc,
		mfaSvc,
		cipher,
		ids,
		clock,
	)
	oidcHandler := authhandler.NewOIDCHandler(oidcSvc, mfaHandler, options.SecureCookie)

	auditSvc := obsapp.NewAuditService(obsrepo.NewAuditRepository(options.DB), obsservice.NewAuditFormatter())
	alertSvc := obsapp.NewAlertService(
		obsrepo.NewAlertConfigRepository(committer),
		committer,
		obsadapter.NewWebhookDispatcherAdapter(notifier),
		cipher,
		ids,
		clock,
	)

	resRepo := accessrepo.NewResourceRepository(committer)
	grantRepo := accessrepo.NewGrantRepository(committer)
	resSvc := accessapp.NewResourceService(resRepo, grantRepo, committer, ids)
	grantSvc := accessapp.NewGrantService(resRepo, grantRepo, committer, clock)
	var isoReader accessapp.GatewayIsolationReader
	if options.Publisher != nil {
		isoReader = publisherIsolationReader{publisher: options.Publisher}
	}
	simSvc := accessapp.NewSimulateService(grantRepo, isoReader, clock)

	a := &app{
		options:         options,
		mux:             http.NewServeMux(),
		sessionService:  sessSvc,
		mfaService:      mfaSvc,
		mfaHandler:      mfaHandler,
		oidcHandler:     oidcHandler,
		grantService:    grantSvc,
		resourceHandler: accesshandler.NewResourceHandler(resSvc),
		grantHandler:    accesshandler.NewGrantHandler(grantSvc),
		simulateHandler: accesshandler.NewSimulateHandler(simSvc),
		auditHandler:    obshandler.NewAuditHandler(auditSvc),
		alertService:    alertSvc,
		alertHandler:    obshandler.NewAlertHandler(alertSvc),
		notifier:        notifier,
		limiter:         limiter,
	}
	var devRevoker idapp.DeviceRevoker
	if options.Devices != nil {
		devRevoker = options.Devices
	}
	userRepo := idrepo.NewUserRepository(committer)
	a.accountService = idapp.NewAccountService(
		userRepo,
		committer,
		idsvc.NewAccessControlService(),
		idsvc.NewPasswordPolicyService(),
		idadapter.NewBcryptHasher(),
		sessSvc,
		mfaSvc,
		adminPublishBridge{app: a},
		devRevoker,
		adminRoleAlertBridge{alerts: alertSvc},
	)
	a.accountHandler = idhandler.NewAccountHandler(a.accountService)
	a.directoryService = idapp.NewDirectoryService(
		idrepo.NewDirectoryRepository(committer, options.Directory),
		userRepo,
		committer,
		idsvc.NewDirectorySyncPlanner(),
		idadapter.NewLDAPAdapter(),
		cipher,
		clock,
		sessSvc,
		mfaSvc,
		adminPublishBridge{app: a},
		devRevoker,
		adminDirAlertBridge{alerts: alertSvc},
		&a.mutation,
	)
	a.directoryHandler = idhandler.NewDirectoryHandler(a.directoryService)
	networkRepo := netrepo.NewRepository(committer, options.DB)
	ovpnSvc := netapp.NewOpenVPNConfigService(
		networkRepo,
		committer,
		netadapter.NewOpenVPNConfigNormalizer(),
		adminOpenVPNRuntimeBridge{options: options},
		adminPublishBridge{app: a},
	)
	wgSvc := netapp.NewWireGuardConfigService(networkRepo, committer)
	siteSvc := netapp.NewSiteService(networkRepo, networkRepo, netsvc.NewTopologyValidator(), committer, ids)
	a.openVPNService = ovpnSvc
	a.openVPNHandler = nethandler.NewOpenVPNHandler(ovpnSvc)
	a.wireGuardHandler = nethandler.NewWireGuardHandler(wgSvc)
	a.siteHandler = nethandler.NewSiteHandler(siteSvc)
	credBackend := credadapter.NewGatewayBackendAdapter(options.Devices)
	credReadRepo := credadapter.NewDeviceReadRepositoryAdapter(committer, options.DB, options.DeviceCertExpiry)
	a.deviceService = credapp.NewDeviceService(credBackend, credReadRepo)
	a.deviceHandler = credhandler.NewDeviceHandler(a.deviceService)
	siteCredSvc := credapp.NewSiteCredentialService(credBackend, credReadRepo, credadapter.NewWindowsBundleAdapter())
	a.siteCredentialHandler = credhandler.NewSiteCredentialHandler(siteCredSvc)
	var histRepo *obsrepo.SessionHistoryRepository
	if historyStore != nil {
		histRepo = obsrepo.NewSessionHistoryRepository(historyStore)
	}
	if histRepo != nil {
		a.historyMetricsService = obsapp.NewHistoryMetricsService(histRepo, &adminTelemetrySource{app: a})
	} else {
		a.historyMetricsService = obsapp.NewHistoryMetricsService(nil, &adminTelemetrySource{app: a})
	}
	a.historyMetricsHandler = obshandler.NewHistoryMetricsHandler(a.historyMetricsService)
	a.mux.HandleFunc("GET /api/auth/providers", a.authProviders)
	a.mux.HandleFunc("GET /api/auth/oidc/start", a.oidcStart)
	a.mux.HandleFunc("GET /api/auth/oidc/callback", a.oidcCallback)
	a.mux.HandleFunc("POST /api/session", a.login)
	a.mux.HandleFunc("POST /api/session/totp", a.verifyTOTP)
	a.route("GET /api/session", func(w http.ResponseWriter, r *http.Request) {
		_, value := a.session(r)
		user := principal(r)
		state, err := a.options.DB.State(r.Context())
		if err != nil {
			fail(w, 500, err)
			return
		}
		mfaEnabled, err := a.isMFAEnabled(r.Context(), user.ID)
		if err != nil {
			fail(w, 500, err)
			return
		}
		write(w, 200, map[string]any{
			"CSRF":               value.csrf,
			"User":               user,
			"MustChangePassword": user.MustChangePassword,
			"MFAEnabled":         mfaEnabled,
			"MFASetupRequired":   user.Admin && state.SecurityPolicy.RequireAdminMFA && !mfaEnabled,
		})
	})
	a.route("DELETE /api/session", func(w http.ResponseWriter, r *http.Request) {
		token, _ := a.session(r)
		if err := a.deleteSession(r.Context(), token); err != nil {
			fail(w, 500, errors.New("退出登录失败，请稍后重试"))
			return
		}
		http.SetCookie(w, &http.Cookie{Name: requestRealm(r).cookieName(), Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: options.SecureCookie, SameSite: http.SameSiteStrictMode})
		write(w, 200, struct{}{})
	})
	a.route("GET /api/wireguard", a.readWireGuard)
	a.route("PUT /api/wireguard", a.saveWireGuard)
	a.route("GET /api/wireguard/peers", a.wireGuardPeers)
	a.route("POST /api/me/wireguard/profile", a.downloadWireGuard)
	a.route("DELETE /api/me/wireguard/profile", a.revokeWireGuard)
	a.route("GET /api/me", a.myVPN)
	a.route("GET /api/me/devices", a.myDevices)
	a.route("POST /api/me/devices", a.createOrDownloadMyDevice)
	a.route("DELETE /api/me/devices/{id}", a.revokeMyDevice)
	a.route("PUT /api/me/password", a.changeOwnPassword)
	a.route("GET /api/me/mfa", a.readMyMFA)
	a.route("POST /api/me/mfa/setup", a.setupMyMFA)
	a.route("POST /api/me/mfa/confirm", a.confirmMyMFA)
	a.route("POST /api/me/mfa/disable", a.disableMyMFA)
	a.route("POST /api/me/mfa/recovery-codes", a.rotateMyRecoveryCodes)
	a.route("POST /api/me/profile", a.downloadProfile)
	a.route("GET /api/auth/oidc", a.readOIDC)
	a.route("PUT /api/auth/oidc", a.saveOIDC)
	a.route("POST /api/auth/oidc/test", a.testOIDC)
	a.route("GET /api/security/policy", a.readSecurityPolicy)
	a.route("PUT /api/security/policy", a.saveSecurityPolicy)
	a.route("GET /api/alerts", a.readAlerts)
	a.route("PUT /api/alerts", a.saveAlerts)
	a.route("POST /api/alerts/test", a.testAlert)
	a.route("DELETE /api/users/{id}/mfa", a.resetUserMFA)
	a.route("GET /api/directory", a.readLDAP)
	a.route("PUT /api/directory", a.saveLDAP)
	a.route("POST /api/directory/test", a.testLDAP)
	a.route("PUT /api/users/{id}/password", a.resetPassword)
	a.route("GET /api/state", a.state)
	a.route("GET /api/audit", a.readAudit)
	a.route("GET /api/audit/export", a.exportAudit)
	a.route("GET /api/sites", a.sitesStatus)
	a.route("POST /api/sites", a.saveSite)
	a.route("PUT /api/sites/{id}", a.saveSite)
	a.route("DELETE /api/sites/{id}", a.deleteSite)
	a.route("POST /api/sites/{id}/profile", a.siteProfile)
	a.route("DELETE /api/sites/{id}/profile", a.revokeSiteProfile)
	a.route("GET /api/sessions", a.sessionsStatus)
	a.route("GET /api/sessions/history", a.sessionHistory)
	a.route("POST /api/sessions/disconnect", a.disconnectSession)
	a.route("GET /api/diagnostics", a.gatewayDiagnostics)
	a.route("POST /api/users", a.createUser)
	a.route("PATCH /api/users/{id}", a.updateUser)
	a.route("GET /api/users/{id}", a.userDetail)
	a.route("PUT /api/users/{id}/modules", a.adminModules)
	a.route("PUT /api/users/{id}/resources", a.userResources)
	a.route("DELETE /api/users/{id}", a.deleteUser)
	a.route("DELETE /api/users/{id}/devices/{deviceId}", a.revokeUserDevice)
	a.route("POST /api/resources", a.createResource)
	a.route("PUT /api/resources/{id}", a.createResource)
	a.route("DELETE /api/resources/{id}", a.removeResource)
	a.route("POST /api/grants", a.grant)
	a.route("DELETE /api/grants", a.revokeGrant)
	a.route("POST /api/policy/simulate", a.simulatePolicy)
	a.route("POST /api/directory/sync", a.sync)
	a.route("POST /api/config/preview", a.previewConfig)
	a.route("PUT /api/config", a.config)
	a.route("POST /api/publish", func(w http.ResponseWriter, r *http.Request) { a.publish(w, r) })
	a.mux.HandleFunc("GET /", a.assets)
	return a
}

func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		if realm := requestRealm(r); realm != personalRealm && realm != adminRealm {
			fail(w, http.StatusBadRequest, errors.New("未知的登录端"))
			return
		}
	}
	a.mux.ServeHTTP(w, r)
}

func (a *app) route(pattern string, handler http.HandlerFunc) {
	a.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		token, value := a.session(r)
		if value.csrf == "" {
			fail(w, 401, errors.New("需要登录"))
			return
		}
		if r.Method != http.MethodGet && subtle.ConstantTimeCompare([]byte(value.csrf), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
			fail(w, 403, errors.New("请求校验失败"))
			return
		}
		if value.realm == personalRealm && !personalRoute(pattern) {
			fail(w, http.StatusForbidden, domain.ErrForbidden)
			return
		}
		// Exempt read-only / outbound-probe POST routes and directory sync (which manages its own lock)
		// so slow network I/O never stalls revocations or Reconcile.
		if r.Method != http.MethodGet && r.URL.Path != "/api/session" && !mutationLockExempt(pattern) {
			a.mutation.Lock()
			defer a.mutation.Unlock()
		}
		state, err := a.options.DB.State(r.Context())
		if err != nil {
			fail(w, 500, err)
			return
		}
		index := slices.IndexFunc(state.Users, func(user domain.User) bool { return user.ID == value.userID })
		if index < 0 || !state.Users[index].Enabled || state.Users[index].SourceDisabled || state.PasswordHashes[value.userID] != value.passwordHash {
			_ = a.deleteSession(r.Context(), token)
			fail(w, 401, errors.New("会话已失效"))
			return
		}
		user := state.Users[index]
		if user.MustChangePassword && !passwordChangeExempt(pattern) {
			failCode(w, http.StatusForbidden, "PASSWORD_CHANGE_REQUIRED", errors.New("请先修改初始密码"))
			return
		}
		needMFA, mfaErr := a.mfaSetupRequired(r.Context(), state, user)
		if mfaErr != nil {
			fail(w, 500, mfaErr)
			return
		}
		if needMFA && !mfaSetupExempt(pattern) {
			failCode(w, http.StatusForbidden, "MFA_SETUP_REQUIRED", errors.New("管理员必须先完成 2FA 绑定"))
			return
		}
		if !permitted(user, pattern) {
			fail(w, 403, domain.ErrForbidden)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, user))
		handler(w, r)
	})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host && origin != "http://"+r.Host {
		fail(w, 403, errors.New("请求来源不匹配"))
		return
	}
	var input struct{ Username, Password, Source string }
	if !decode(w, r, &input) {
		return
	}
	if input.Source != "" && input.Source != "local" && input.Source != "ldap" {
		fail(w, 400, errors.New("未知的登录来源"))
		return
	}
	now := time.Now()
	ip := clientIP(r, a.options.TrustedProxies)
	if !a.limiter.Acquire(ip, input.Username, now) {
		fail(w, 429, errors.New("登录尝试过于频繁，请稍后重试"))
		return
	}
	authFailed := false
	defer func() {
		a.limiter.Release(ip, input.Username, authFailed, time.Now())
	}()
	initial, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	var user domain.User
	if input.Source == "ldap" {
		config, configErr := a.ldapSettings(r.Context())
		err = errors.New("LDAP 登录失败")
		if configErr == nil && config.URL != "" {
			for _, candidate := range initial.Users {
				if candidate.Source == config.ID && candidate.Enabled && !candidate.SourceDisabled && strings.EqualFold(candidate.Username, strings.TrimSpace(input.Username)) {
					ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
					err = config.Authenticate(ctx, candidate.Username, candidate.ExternalID, input.Password)
					cancel()
					if err == nil {
						user = candidate
					}
					break
				}
			}
		}
	} else {
		user, err = a.options.DB.AuthenticateLocal(r.Context(), input.Username, input.Password)
	}
	if err != nil {
		authFailed = true
		fail(w, 401, errors.New("账号或密码错误"))
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	index := slices.IndexFunc(state.Users, func(current domain.User) bool {
		return current.ID == user.ID && current.Enabled && !current.SourceDisabled
	})
	if index < 0 || state.PasswordHashes[user.ID] != initial.PasswordHashes[user.ID] {
		fail(w, 401, errors.New("账号或密码错误"))
		return
	}
	user = state.Users[index]
	realm := requestRealm(r)
	mfaEnabled, mfaErr := a.isMFAEnabled(r.Context(), user.ID)
	if mfaErr != nil {
		fail(w, 500, mfaErr)
		return
	}
	if mfaEnabled {
		if err := a.issueMFAChallenge(r.Context(), w, r, realm, user.ID); err != nil {
			fail(w, 500, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		write(w, 200, map[string]any{"MFARequired": true})
		return
	}
	a.issueSessionResponse(w, r, realm, state, user, false)
}

func (a *app) assets(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || a.options.StaticDir == "" {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == "/" || !strings.Contains(filepath.Base(r.URL.Path), ".") {
		http.ServeFile(w, r, filepath.Join(a.options.StaticDir, "index.html"))
		return
	}
	http.FileServer(http.Dir(a.options.StaticDir)).ServeHTTP(w, r)
}

func (a *app) state(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	user := principal(r)
	response := map[string]any{"Data": managementView(state, user)}
	if user.Can(domain.ModuleAudit) {
		var events []domain.Event
		if recent, ok := a.options.DB.(interface {
			AuditRecent(context.Context, int) ([]domain.Event, error)
		}); ok {
			events, err = recent.AuditRecent(r.Context(), 50)
		} else {
			events, err = a.options.DB.Audit(r.Context())
			if len(events) > 50 {
				events = events[len(events)-50:]
			}
		}
		if err != nil {
			fail(w, 500, err)
			return
		}
		response["Audit"] = auditEntries(events, state)
	}
	if user.Can(domain.ModuleDirectory) {
		configured, err := a.ldapSettingsRaw(r.Context())
		if err != nil {
			fail(w, 500, err)
			return
		}
		response["DirectoryConfigured"] = configured.URL != ""
	}
	if !permitted(user, "POST /api/publish") {
		write(w, 200, response)
		return
	}

	desired, err := a.options.DB.Latest(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.mu.Lock()
	last := a.last
	a.mu.Unlock()
	active, activeErr := a.options.Publisher.Status(r.Context())
	if activeErr == nil {
		last.Active = active
		digest, _ := gateway.SnapshotDigest(desired)
		if desired.Version == active.Version && digest == active.Digest && !active.Blocked && !active.ConfigPaused && len(active.Isolated) == 0 && publish.RuntimeConfirmed(desired, active) {
			last.State = "applied"
			last.Err = nil
		} else if last.State == "" || last.DesiredVersion != desired.Version || last.State == "applied" {
			last.State = "pending"
			last.Err = nil
		}
	} else {
		last.Active = publish.Result{}.Active
		last.State = "unavailable"
		last.Err = activeErr
	}
	last.DesiredVersion = desired.Version
	message := ""
	if last.Err != nil {
		message = last.Err.Error()
	}
	if last.Active.ConfigPaused {
		last.State = "config-paused"
		message = "VPN 转发已暂停。请检查网关运行状态并重试发布。"
	}
	var activeView any = map[string]any{"Version": last.Active.Version}
	if user.IsSuperAdmin() {
		activeView = last.Active
	}
	response["Policy"] = map[string]any{"State": last.State, "Active": activeView, "DesiredVersion": last.DesiredVersion, "Error": message}
	write(w, 200, response)
}

func (a *app) createUser(w http.ResponseWriter, r *http.Request) {
	a.accountHandler.Create(w, r, principal(r).ID)
}

func (a *app) updateUser(w http.ResponseWriter, r *http.Request) {
	actor := principal(r)
	a.accountHandler.Update(w, r, valueobject.Actor{ID: actor.ID, Username: actor.Username}, r.PathValue("id"))
}

type adminPublishBridge struct {
	app *app
}

func (b adminPublishBridge) Publish(ctx context.Context) error {
	if b.app.options.Publisher == nil {
		return nil
	}
	result := b.app.PublishGateway(ctx)
	if result.State != "applied" {
		return fmt.Errorf("策略版本 %d %s: %v", result.DesiredVersion, result.State, result.Err)
	}
	return nil
}

type adminRoleAlertBridge struct {
	alerts *obsapp.AlertService
}

func (b adminRoleAlertBridge) NotifyAdminRoleChanged(ctx context.Context, title, body, fingerprint, _ string) {
	if b.alerts == nil {
		return
	}
	b.alerts.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertAdminRoleChanged,
		Title:       title,
		Body:        body,
		Fingerprint: fingerprint,
	})
}

func (a *app) createResource(w http.ResponseWriter, r *http.Request) {
	if a.resourceHandler.Save(w, r, principal(r).ID) {
		a.publish(w, r)
	}
}

func (a *app) removeResource(w http.ResponseWriter, r *http.Request) {
	if a.resourceHandler.Remove(w, r, principal(r).ID) {
		a.publish(w, r)
	}
}

func (a *app) grant(w http.ResponseWriter, r *http.Request) {
	if a.grantHandler.Add(w, r, principal(r).ID) {
		a.publish(w, r)
	}
}

func (a *app) revokeGrant(w http.ResponseWriter, r *http.Request) {
	if a.grantHandler.Revoke(w, r, principal(r).ID) {
		a.publish(w, r)
	}
}

func (a *app) downloadProfile(w http.ResponseWriter, r *http.Request) {
	a.deviceHandler.DownloadOpenVPNProfile(w, r, principal(r).ID)
}

type adminDirAlertBridge struct {
	alerts *obsapp.AlertService
}

func (b adminDirAlertBridge) NotifyDirectorySyncFailed(ctx context.Context, trigger string, err error) {
	if b.alerts == nil {
		return
	}
	b.alerts.Emit(ctx, obsmodel.AlertMessage{
		Event:       obsmodel.AlertLDAPSyncFailed,
		Title:       "LDAP 目录同步失败",
		Body:        fmt.Sprintf("触发方式：%s；错误：%v", trigger, err),
		Fingerprint: "ldap-sync",
	})
}

func (a *app) sync(w http.ResponseWriter, r *http.Request) {
	a.directoryHandler.Sync(w, r, principal(r).ID)
}

func (a *app) change(w http.ResponseWriter, r *http.Request, action string, change func(*domain.State) error) {
	if err := a.options.DB.Update(r.Context(), principal(r).ID, action, change); err != nil {
		fail(w, 400, err)
		return
	}
	a.publish(w, r)
}

func (a *app) publish(w http.ResponseWriter, r *http.Request) {
	if a.apply(w, r) {
		write(w, 200, struct{}{})
	}
}

// PublishGateway publishes the latest desired policy to the gateway while consistently
// updating a.last, Prometheus publish metrics, and isolation/failure alerts.
func (a *app) PublishGateway(ctx context.Context) publish.Result {
	start := time.Now()
	result := a.options.Publisher.PublishLatest(ctx)
	a.recordPublishMetric(result.State == "applied", time.Since(start))
	a.mu.Lock()
	a.last = result
	a.mu.Unlock()
	if len(result.Active.Isolated) > 0 {
		a.emitAlert(ctx, notify.Message{
			Event:       domain.AlertDeviceIsolated,
			Title:       "存在 VPN 设备被隔离",
			Body:        fmt.Sprintf("策略版本 %d 发布期间共有 %d 个隧道地址处于隔离状态", result.DesiredVersion, len(result.Active.Isolated)),
			Fingerprint: fmt.Sprintf("isolated-%d", len(result.Active.Isolated)),
		})
	}
	if result.State != "applied" {
		a.emitAlert(ctx, notify.Message{
			Event:       domain.AlertPolicyPublishFailed,
			Title:       "网关策略发布失败",
			Body:        fmt.Sprintf("策略版本 %d 状态=%s：%v", result.DesiredVersion, result.State, result.Err),
			Fingerprint: fmt.Sprintf("publish-%d", result.DesiredVersion),
		})
	}
	return result
}

func (a *app) apply(w http.ResponseWriter, r *http.Request) bool {
	result := a.PublishGateway(r.Context())
	if result.State != "applied" {
		fail(w, 502, fmt.Errorf("策略版本 %d %s: %v", result.DesiredVersion, result.State, result.Err))
		return false
	}
	return true
}

func decode(w http.ResponseWriter, r *http.Request, input any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(input); err != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, 400, errors.New("无效的请求数据"))
		return false
	}
	return true
}

func identifier() (string, error) {
	var value [32]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(value[:]), nil
}

func write(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func fail(w http.ResponseWriter, status int, err error) {
	if errors.Is(err, domain.ErrForbidden) {
		status = http.StatusForbidden
	}
	write(w, status, map[string]string{"Error": err.Error()})
}

func failCode(w http.ResponseWriter, status int, code string, err error) {
	if errors.Is(err, domain.ErrForbidden) {
		status = http.StatusForbidden
	}
	payload := map[string]string{"Error": err.Error()}
	if code != "" {
		payload["Code"] = code
	}
	write(w, status, payload)
}

func mutationLockExempt(pattern string) bool {
	switch pattern {
	case "POST /api/directory/sync",
		"POST /api/directory/test",
		"POST /api/auth/oidc/test",
		"POST /api/alerts/test",
		"POST /api/policy/simulate",
		"POST /api/config/preview":
		return true
	default:
		return false
	}
}

func passwordChangeExempt(pattern string) bool {
	switch pattern {
	case "GET /api/session", "DELETE /api/session", "PUT /api/me/password":
		return true
	default:
		return false
	}
}

// ValidateListener requires TLS for network-facing deployments.
func ValidateListener(address, cert, key string) error {
	if cert != "" && key != "" {
		return nil
	}
	if cert != "" || key != "" {
		return fmt.Errorf("both TLS certificate and key are required")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("TLS is required on a non-loopback listener")
	}
	return nil
}

// LoadPassword reads the initial administrator secret from the supplied file.
func LoadPassword(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	password := strings.TrimSpace(string(data))
	if err := application.ValidateLocalPassword(password); err != nil {
		return "", fmt.Errorf("管理员初始化密码: %w", err)
	}
	return password, nil
}

// Reconcile restores pending policy and completes interrupted certificate revocations.
func (a *app) Reconcile(ctx context.Context) error {
	a.purgeExpiredSessions(ctx)
	a.purgeExpiredMFAChallenges(ctx)
	a.mutation.Lock()
	defer a.mutation.Unlock()
	state, err := a.options.DB.State(ctx)
	if err != nil {
		return err
	}
	var failures []error
	if a.options.ReadConfig != nil {
		actual, err := a.options.ReadConfig(ctx)
		if err != nil {
			failures = append(failures, fmt.Errorf("read applied OpenVPN config: %w", err))
		} else if !reflect.DeepEqual(state.Instance, actual) {
			err := a.options.DB.Update(ctx, "system", "openvpn.reconcile", func(state *domain.State) error {
				state.Instance = actual
				return nil
			})
			if err != nil {
				failures = append(failures, err)
			}
		}
	}
	if _, err := a.options.DB.ExpireGrants(ctx, time.Now().UTC()); err != nil {
		failures = append(failures, fmt.Errorf("expire grants: %w", err))
	}
	result := a.PublishGateway(ctx)
	if result.State != "applied" {
		a.observeGatewayHealth(ctx, false, fmt.Sprintf("策略版本 %d 状态=%s：%v", result.DesiredVersion, result.State, result.Err))
		failures = append(failures, result.Err)
		return errors.Join(failures...)
	}
	a.observeGatewayHealth(ctx, true, "")
	if a.options.Diagnostics != nil {
		if diag, diagErr := a.options.Diagnostics(ctx); diagErr == nil {
			if diag.OpenVPN.Configured && diag.OpenVPN.ServerCertExpiry != "" && diag.OpenVPN.ServerCertDays <= 30 {
				a.emitAlert(ctx, notify.Message{
					Event:       domain.AlertCertExpiring,
					Title:       "OpenVPN 服务端证书即将到期",
					Body:        fmt.Sprintf("剩余有效期约 %d 天（到期时间：%s）", diag.OpenVPN.ServerCertDays, diag.OpenVPN.ServerCertExpiry),
					Fingerprint: "server-cert-" + diag.OpenVPN.ServerCertExpiry,
				})
			}
		}
	}
	if a.options.Devices != nil {
		now := time.Now().UTC()
		for _, device := range state.Devices {
			if device.Enabled || device.Revoked {
				continue
			}
			stalePending := device.Pending && device.AccountProfile && device.SiteID == "" && !device.CreatedAt.IsZero() && now.Sub(device.CreatedAt) > 15*time.Minute
			expiredDelivery := device.Pending && !device.AccountProfile && device.SiteID == "" && !now.Before(device.DeliveryUntil)
			if !device.Pending || stalePending || expiredDelivery {
				if err := a.options.Devices.Revoke(ctx, device.ID, "system"); err != nil {
					failures = append(failures, fmt.Errorf("revoke %s: %w", device.ID, err))
				}
			}
		}
	}
	return errors.Join(failures...)
}

func (a *app) resetPassword(w http.ResponseWriter, r *http.Request) {
	a.accountHandler.ResetPassword(w, r, principal(r).ID, r.PathValue("id"))
}

func (a *app) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	var input struct{ CurrentPassword, NewPassword string }
	if !decode(w, r, &input) {
		return
	}
	user := principal(r)
	if user.Source != "" {
		fail(w, 400, errors.New("仅本地账号支持在平台内修改密码"))
		return
	}
	if input.NewPassword == input.CurrentPassword {
		fail(w, 400, errors.New("新密码不能与当前密码相同"))
		return
	}
	if err := application.ValidateLocalPassword(input.NewPassword); err != nil {
		fail(w, 400, err)
		return
	}
	now := time.Now()
	ip := clientIP(r, a.options.TrustedProxies)
	limiterKey := "pwchange:" + user.ID
	if !a.limiter.Acquire(ip, limiterKey, now) {
		fail(w, http.StatusTooManyRequests, errors.New("密码验证尝试过于频繁，请稍后重试"))
		return
	}
	outcome := "neutral"
	defer func() {
		switch outcome {
		case "failed":
			a.limiter.Release(ip, limiterKey, true, time.Now())
		case "succeeded":
			a.limiter.Release(ip, limiterKey, false, time.Now())
		default:
			a.limiter.ReleaseNeutral(ip, limiterKey)
		}
	}()

	newHash, err := a.options.DB.ChangeOwnPassword(r.Context(), user.ID, input.CurrentPassword, input.NewPassword)
	if err != nil {
		if errors.Is(err, application.ErrCurrentPassword) {
			outcome = "failed"
		}
		fail(w, 400, err)
		return
	}
	outcome = "succeeded"

	newToken, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	newCSRF, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	realm := requestRealm(r)
	issuedAt := time.Now()
	if err := a.rotateUserSession(r.Context(), user.ID, newToken, session{
		realm:        realm,
		userID:       user.ID,
		passwordHash: newHash,
		csrf:         newCSRF,
		expires:      issuedAt.Add(8 * time.Hour),
	}, issuedAt); err != nil {
		fail(w, 500, err)
		return
	}
	a.deleteUserMFAChallenges(r.Context(), user.ID)
	user.MustChangePassword = false
	http.SetCookie(w, &http.Cookie{Name: realm.cookieName(), Value: newToken, Path: "/", MaxAge: 28800, HttpOnly: true, Secure: a.options.SecureCookie, SameSite: http.SameSiteStrictMode})
	write(w, 200, map[string]any{"CSRF": newCSRF, "User": user})
}
