package router_test

import (
	"context"
	"net/http"
	"net/netip"
	"sync"
	"time"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepoContract "github.com/goairix/openvpn/internal/domain/auth/repository"
	authsvc "github.com/goairix/openvpn/internal/domain/auth/service"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	netsvc "github.com/goairix/openvpn/internal/domain/network/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obssvc "github.com/goairix/openvpn/internal/domain/observability/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	authadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/auth"
	credadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/credential"
	gwadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/gateway"
	idadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/identity"
	netadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/network"
	obsadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/observability"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	gwrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/gateway"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	netrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/network"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/secretbox"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
	gateway "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
	httpserver "github.com/goairix/openvpn/internal/infrastructure/server/http"
	accesshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/access"
	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
	credhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/credential"
	gwhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/gateway"
	idhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/identity"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
	obshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/observability"
	statehandler "github.com/goairix/openvpn/internal/interfaces/http/handler/state"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
	"github.com/goairix/openvpn/internal/interfaces/http/router"
)

const (
	mfaChallengeCookie      = authhandler.MFAChallengeCookieName
	oidcTxCookie            = authhandler.OIDCTxCookieName
	loginIPWindow           = authsvc.LoginIPWindow
	loginIPMaxFailures      = authsvc.LoginIPMaxFailures
	loginAccountMaxFailures = authsvc.LoginAccountMaxFailures
	loginAccountLockout     = authsvc.LoginAccountLockout
)

type sessionRealm = authmodel.SessionRealm

const (
	personalRealm = authmodel.RealmPersonal
	adminRealm    = authmodel.RealmAdmin
)

type session struct {
	realm        sessionRealm
	userID       string
	passwordHash string
	csrf         string
	expires      time.Time
}

func sessionTokenHash(token string) string { return authapp.HashToken(token) }
func newLoginLimiter() *authsvc.LoginGuard { return authsvc.NewLoginGuard() }
func ParseTrustedProxies(raw string) ([]netip.Prefix, error) {
	return middleware.ParseTrustedProxies(raw)
}
func clientIP(r *http.Request, trusted []netip.Prefix) string {
	return middleware.ClientIP(r, trusted)
}

type auditEntry = obsmodel.FormattedAuditEvent
type deviceView = credmodel.DeviceView

func toDomainIdentityUser(u domain.User) idmodel.User {
	mods := make([]idmodel.Module, len(u.Modules))
	for i, m := range u.Modules {
		mods[i] = idmodel.Module(m)
	}
	return idmodel.User{
		ID:                 u.ID,
		Username:           u.Username,
		DisplayName:        u.DisplayName,
		Admin:              u.Admin,
		SuperAdmin:         u.SuperAdmin,
		Modules:            mods,
		Source:             u.Source,
		ExternalID:         u.ExternalID,
		Enabled:            u.Enabled,
		SourceDisabled:     u.SourceDisabled,
		NeedsReview:        u.NeedsReview,
		Deleted:            u.Deleted,
		MustChangePassword: u.MustChangePassword,
	}
}

func permitted(user domain.User, pattern string) bool {
	return middleware.Permitted(toDomainIdentityUser(user), pattern)
}

func managementView(state domain.State, user domain.User) map[string]any {
	committer := uow.NewStateUpdaterCommitter(staticStateUpdater{state: state})
	repo := accessrepo.NewPortalViewRepository(committer)
	data, _ := repo.ManagementData(context.Background(), toDomainIdentityUser(user))
	return data
}

func auditEntries(events []domain.Event, state domain.State) []auditEntry {
	obsEvents := make([]obsmodel.AuditEvent, len(events))
	for i, e := range events {
		obsEvents[i] = obsmodel.AuditEvent{At: e.At, Actor: e.Actor, Action: e.Action}
	}
	catalog := obsmodel.AuditCatalog{
		UserNames:       make(map[string]string, len(state.Users)),
		ResourceNames:   make(map[string]string, len(state.ResourceNames)),
		SiteNames:       make(map[string]string, len(state.Sites)),
		DepartmentNames: make(map[string]string, len(state.DepartmentNames)),
		GroupNames:      make(map[string]string, len(state.Groups)),
		DeviceOwners:    make(map[string]string, len(state.Devices)),
	}
	for _, u := range state.Users {
		label := u.Username
		if u.DisplayName != "" && u.DisplayName != u.Username {
			label = u.DisplayName + "（" + u.Username + "）"
		}
		catalog.UserNames[u.ID] = label
	}
	for id, name := range state.ResourceNames {
		catalog.ResourceNames[id] = name
	}
	for id, s := range state.Sites {
		catalog.SiteNames[id] = s.Name
	}
	for id, name := range state.DepartmentNames {
		catalog.DepartmentNames[id] = name
	}
	for id, name := range state.Groups {
		catalog.GroupNames[id] = name
	}
	for _, d := range state.Devices {
		catalog.DeviceOwners[d.ID] = d.UserID
	}
	return obssvc.NewAuditFormatter().Format(obsEvents, catalog)
}

type staticStateUpdater struct {
	state domain.State
}

func (s staticStateUpdater) State(context.Context) (domain.State, error) { return s.state, nil }
func (s staticStateUpdater) Update(context.Context, string, string, func(*domain.State) error) error {
	return nil
}

func ValidateListener(addr, cert, key string) error {
	return httpserver.ValidateListener(addr, cert, key)
}
func ValidateMetricsListener(addr, token string) error {
	return httpserver.ValidateMetricsListener(addr, token)
}
func LoadMetricsToken(path string) (string, error) { return httpserver.LoadMetricsToken(path) }
func LoadPassword(path string) (string, error)     { return httpserver.LoadPassword(path) }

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

// testGateway matches legacy publish.Gateway for test fakes.
type testGateway interface {
	ApplyPolicy(context.Context, gateway.Snapshot) (gateway.PolicyStatus, error)
	ReadPolicy(context.Context) (gateway.PolicyStatus, error)
	Isolate(context.Context, uint64, []netip.Addr) (gateway.PolicyStatus, error)
}

type testPolicySource interface {
	Latest(context.Context) (gateway.Snapshot, error)
	Policy(context.Context, uint64) (gateway.Snapshot, error)
}

type testPublisherSpec struct {
	source testPolicySource
	gw     testGateway
}

func newTestPublisher(source testPolicySource, gw testGateway) *testPublisherSpec {
	return &testPublisherSpec{source: source, gw: gw}
}

func (p *testPublisherSpec) PublishLatest(ctx context.Context) gwmodel.PublishResult {
	coord := gwapp.NewPublishCoordinator(
		gwrepo.NewSnapshotRepository(p.source),
		gwadapter.NewSocketTransportAdapter(p.gw),
		gwsvc.NewRevocationPlanner(),
		nil,
		nil,
	)
	return coord.PublishLatest(ctx)
}

type Options struct {
	DB               ManagementStore
	Publisher        *testPublisherSpec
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

type dynamicStoreBridge struct {
	opts *Options
}

func (b dynamicStoreBridge) State(ctx context.Context) (domain.State, error) {
	if b.opts.DB == nil {
		return domain.State{}, nil
	}
	return b.opts.DB.State(ctx)
}

func (b dynamicStoreBridge) Update(ctx context.Context, actor, action string, mutate func(*domain.State) error) error {
	if b.opts.DB == nil {
		return nil
	}
	return b.opts.DB.Update(ctx, actor, action, mutate)
}

func (b dynamicStoreBridge) Record(ctx context.Context, actor, action string) error {
	if b.opts.DB == nil {
		return nil
	}
	return b.opts.DB.Record(ctx, actor, action)
}

func (b dynamicStoreBridge) Audit(ctx context.Context) ([]domain.Event, error) {
	if b.opts.DB == nil {
		return nil, nil
	}
	return b.opts.DB.Audit(ctx)
}

func (b dynamicStoreBridge) AuditQuery(ctx context.Context, filter domain.AuditFilter) ([]domain.Event, int, error) {
	if q, ok := b.opts.DB.(interface {
		AuditQuery(context.Context, domain.AuditFilter) ([]domain.Event, int, error)
	}); ok {
		return q.AuditQuery(ctx, filter)
	}
	return nil, 0, nil
}

type testOVPNRuntimeBridge struct {
	opts *Options
}

func (b testOVPNRuntimeBridge) ReadConfig(ctx context.Context) (*netmodel.OpenVPNConfig, error) {
	if b.opts.ReadConfig == nil {
		return nil, nil
	}
	cfg, err := b.opts.ReadConfig(ctx)
	if err != nil || cfg == nil {
		return nil, err
	}
	res := netadapter.FromDomainOpenVPNConfig(*cfg)
	return &res, nil
}

func (b testOVPNRuntimeBridge) PublishConfig(ctx context.Context, cfg netmodel.OpenVPNConfig) error {
	if b.opts.PublishConfig == nil {
		return nil
	}
	return b.opts.PublishConfig(ctx, netadapter.ToDomainOpenVPNConfig(cfg))
}

func (b testOVPNRuntimeBridge) ConfigBarrier(ctx context.Context, paused bool) error {
	if b.opts.ConfigBarrier == nil {
		return nil
	}
	return b.opts.ConfigBarrier(ctx, paused)
}

func (b testOVPNRuntimeBridge) ConfigReady(ctx context.Context) error {
	if b.opts.ConfigReady == nil {
		return nil
	}
	return b.opts.ConfigReady(ctx)
}

type testRuntimeQueryBridge struct {
	opts *Options
}

func (b testRuntimeQueryBridge) HasSessions() bool       { return b.opts.Sessions != nil }
func (b testRuntimeQueryBridge) HasDisconnect() bool     { return b.opts.Disconnect != nil }
func (b testRuntimeQueryBridge) HasWireGuardPeers() bool { return b.opts.WireGuardPeers != nil }
func (b testRuntimeQueryBridge) HasDiagnostics() bool    { return b.opts.Diagnostics != nil }

func (b testRuntimeQueryBridge) Sessions(ctx context.Context) ([]gwmodel.OpenVPNSession, error) {
	return (&gwadapter.RuntimeQueryAdapter{SessionsFn: b.opts.Sessions}).Sessions(ctx)
}
func (b testRuntimeQueryBridge) Disconnect(ctx context.Context, t gwmodel.SessionTarget) error {
	return (&gwadapter.RuntimeQueryAdapter{DisconnectFn: b.opts.Disconnect}).Disconnect(ctx, t)
}
func (b testRuntimeQueryBridge) WireGuardPeers(ctx context.Context) ([]gwmodel.WireGuardPeer, error) {
	return (&gwadapter.RuntimeQueryAdapter{WireGuardPeersFn: b.opts.WireGuardPeers}).WireGuardPeers(ctx)
}
func (b testRuntimeQueryBridge) Diagnostics(ctx context.Context) (gwmodel.GatewayDiagnostics, error) {
	return (&gwadapter.RuntimeQueryAdapter{DiagnosticsFn: b.opts.Diagnostics}).Diagnostics(ctx)
}

type app = testApp

type testApp struct {
	options               *Options
	handler               http.Handler
	sessionService        *authapp.SessionService
	directoryService      *idapp.DirectoryService
	openVPNService        *netapp.OpenVPNConfigService
	publishCoordinator    *gwapp.PublishCoordinator
	runtimeService        *gwapp.RuntimeService
	historyMetricsService *obsapp.HistoryMetricsService
	historyMetricsHandler *obshandler.HistoryMetricsHandler
	telemetry             obsapp.LiveTelemetrySource
}

func (a *testApp) ldapSettings(ctx context.Context) (directory.LDAP, error) {
	cfg, err := a.directoryService.ReadConfigDecrypted(ctx)
	if err != nil {
		return directory.LDAP{}, err
	}
	return directory.LDAP{
		ID:               cfg.ID,
		URL:              cfg.URL,
		StartTLS:         cfg.StartTLS,
		BindDN:           cfg.BindDN,
		Password:         cfg.Password,
		PasswordFile:     cfg.PasswordFile,
		BaseDN:           cfg.BaseDN,
		UserFilter:       cfg.UserFilter,
		GroupFilter:      cfg.GroupFilter,
		DepartmentFilter: cfg.DepartmentFilter,
		Fields: directory.LDAPFields{
			UserID:           cfg.Fields.UserID,
			Username:         cfg.Fields.Username,
			UserName:         cfg.Fields.UserName,
			UserDepartment:   cfg.Fields.UserDepartment,
			DepartmentID:     cfg.Fields.DepartmentID,
			DepartmentName:   cfg.Fields.DepartmentName,
			DepartmentParent: cfg.Fields.DepartmentParent,
			GroupID:          cfg.Fields.GroupID,
			GroupName:        cfg.Fields.GroupName,
			GroupMember:      cfg.Fields.GroupMember,
			GroupMemberBy:    cfg.Fields.GroupMemberBy,
			Disabled:         cfg.Fields.Disabled,
			DisabledValue:    cfg.Fields.DisabledValue,
		},
		SyncIntervalMinutes: cfg.SyncIntervalMinutes,
	}, nil
}

func (a *testApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.handler.ServeHTTP(w, r)
}

func (a *testApp) saveSession(ctx context.Context, token string, s session, now time.Time) error {
	return a.sessionService.Save(ctx, token, authmodel.SessionRecord{
		Realm:        s.realm,
		UserID:       s.userID,
		PasswordHash: s.passwordHash,
		CSRF:         s.csrf,
		ExpiresAt:    s.expires.UTC(),
		CreatedAt:    now.UTC(),
	})
}

func (a *testApp) publishConfig(ctx context.Context, prev *domain.Config, next domain.Config, actor string) error {
	var p *netmodel.OpenVPNConfig
	if prev != nil {
		v := netadapter.FromDomainOpenVPNConfig(*prev)
		p = &v
	}
	return a.openVPNService.PublishWithRollback(ctx, p, netadapter.FromDomainOpenVPNConfig(next), actor)
}

func (a *testApp) PublishGateway(ctx context.Context) gwmodel.PublishResult {
	if a.publishCoordinator == nil {
		return gwmodel.PublishResult{State: "applied"}
	}
	return a.publishCoordinator.PublishLatest(ctx)
}

func (a *testApp) Reconcile(ctx context.Context) error {
	return a.runtimeService.Reconcile(ctx)
}

func (a *testApp) SampleObservability(ctx context.Context, now time.Time, retentionDays int) {
	a.historyMetricsService.SampleWith(ctx, now, retentionDays, a.telemetry)
}

func (a *testApp) MetricsHandler(bearerToken string) http.Handler {
	return a.historyMetricsHandler.MetricsHandler(bearerToken)
}

func resolveSessionStore(opts Options) domain.SessionStore {
	if opts.SessionStore != nil {
		return opts.SessionStore
	}
	if p, ok := opts.DB.(interface{ SessionStore() domain.SessionStore }); ok {
		return p.SessionStore()
	}
	if d, ok := opts.DB.(domain.SessionStore); ok {
		return d
	}
	return nil
}

func resolveMFAStore(opts Options) domain.MFAStore {
	if opts.MFAStore != nil {
		return opts.MFAStore
	}
	if p, ok := opts.DB.(interface{ MFAStore() domain.MFAStore }); ok {
		return p.MFAStore()
	}
	if d, ok := opts.DB.(domain.MFAStore); ok {
		return d
	}
	return nil
}

func resolveHistoryStore(opts Options) domain.SessionHistoryStore {
	if opts.HistoryStore != nil {
		return opts.HistoryStore
	}
	if p, ok := opts.DB.(interface {
		SessionHistoryStore() domain.SessionHistoryStore
	}); ok {
		return p.SessionHistoryStore()
	}
	if d, ok := opts.DB.(domain.SessionHistoryStore); ok {
		return d
	}
	return nil
}

// New constructs a full DDD router harness matching legacy admin.New(Options) for integration tests.
func New(options Options) *testApp {
	opts := &options
	oidcClient := opts.OIDCClient
	if oidcClient == nil {
		oidcClient = auth.NewOIDCClient(auth.NetGuardOptions{AllowPrivate: true})
	}
	notifier := opts.Notifier
	if notifier == nil {
		notifier = notify.NewDispatcher(auth.NetGuardOptions{AllowPrivate: true})
	}
	bridge := dynamicStoreBridge{opts: opts}
	committer := uow.NewStateUpdaterCommitter(bridge)
	cipher := sharedadapter.NewSecretCipher(opts.SecretBox)
	clock := sharedadapter.NewSystemClock()
	ids := sharedadapter.NewCryptoIDGenerator()
	limiter := authsvc.NewLoginGuard()
	pwPolicy := idsvc.NewPasswordPolicyService()
	hasher := idadapter.NewBcryptHasher()
	var mutationMu sync.Mutex

	sessSvc := authapp.NewSessionService(authrepo.NewSessionRepository(resolveSessionStore(*opts)), ids, clock)
	var mfaRepo authrepoContract.MFARepository
	if ms := resolveMFAStore(*opts); ms != nil {
		mfaRepo = authrepo.NewMFARepository(ms)
	}
	settingsRepo := authrepo.NewAuthSettingsRepository(committer, bridge, opts.Directory)
	mfaSvc := authapp.NewMFAService(
		mfaRepo,
		settingsRepo,
		committer,
		authadapter.NewTOTPAdapter(),
		authsvc.NewMFAPolicyService(),
		limiter,
		sessSvc,
		cipher,
		ids,
		clock,
	)
	mfaHandler := authhandler.NewMFAHandler(mfaSvc, opts.SecureCookie)
	oidcSvc := authapp.NewOIDCService(
		settingsRepo,
		committer,
		authadapter.NewOIDCAdapter(oidcClient),
		authsvc.NewMFAPolicyService(),
		sessSvc,
		mfaSvc,
		cipher,
		ids,
		clock,
	)
	oidcHandler := authhandler.NewOIDCHandler(oidcSvc, mfaHandler, opts.SecureCookie)

	var auditBackend obsrepo.AuditBackend
	if opts.DB != nil {
		auditBackend = opts.DB
	} else {
		auditBackend = bridge
	}
	auditSvc := obsapp.NewAuditService(obsrepo.NewAuditRepository(auditBackend), obssvc.NewAuditFormatter())
	alertSvc := obsapp.NewAlertService(
		obsrepo.NewAlertConfigRepository(committer),
		committer,
		obsadapter.NewWebhookDispatcherAdapter(notifier),
		cipher,
		ids,
		clock,
	)
	var histRepo *obsrepo.SessionHistoryRepository
	if hs := resolveHistoryStore(*opts); hs != nil {
		histRepo = obsrepo.NewSessionHistoryRepository(hs)
	}
	var histSvc *obsapp.HistoryMetricsService
	if histRepo != nil {
		histSvc = obsapp.NewHistoryMetricsService(histRepo, nil)
	} else {
		histSvc = obsapp.NewHistoryMetricsService(nil, nil)
	}
	histHandler := obshandler.NewHistoryMetricsHandler(histSvc)

	planner := gwsvc.NewRevocationPlanner()
	var snapRepo *gwrepo.SnapshotRepository
	var transport gwport.GatewayTransport
	var pubCoord *gwapp.PublishCoordinator
	if opts.Publisher != nil {
		snapRepo = gwrepo.NewSnapshotRepository(opts.Publisher.source)
		transport = gwadapter.NewSocketTransportAdapter(opts.Publisher.gw)
		pubCoord = gwapp.NewPublishCoordinator(snapRepo, transport, planner, histSvc, alertSvc)
	}
	var pubHandler *gwhandler.PublishHandler
	if pubCoord != nil {
		pubHandler = gwhandler.NewPublishHandler(pubCoord)
	}

	var devRevoker idapp.DeviceRevoker
	if opts.Devices != nil {
		devRevoker = opts.Devices
	}
	var accPub idapp.PolicyPublisher
	var netPub netapp.PolicyPublisher
	if pubCoord != nil {
		accPub = pubCoord
		netPub = pubCoord
	}

	userRepo := idrepo.NewUserRepository(committer)
	accSvc := idapp.NewAccountService(
		userRepo,
		committer,
		idsvc.NewAccessControlService(),
		pwPolicy,
		hasher,
		sessSvc,
		mfaSvc,
		accPub,
		devRevoker,
		alertSvc,
	)
	dirSvc := idapp.NewDirectoryService(
		idrepo.NewDirectoryRepository(committer, opts.Directory),
		userRepo,
		committer,
		idsvc.NewDirectorySyncPlanner(),
		idadapter.NewLDAPAdapter(),
		cipher,
		clock,
		sessSvc,
		mfaSvc,
		accPub,
		devRevoker,
		alertSvc,
		&mutationMu,
	)
	authFlowSvc := authapp.NewAuthFlowService(
		userRepo,
		settingsRepo,
		committer,
		sessSvc,
		mfaSvc,
		limiter,
		pwPolicy,
		hasher,
		dirSvc,
		ids,
		clock,
	)
	sessHandler := authhandler.NewSessionHandler(authFlowSvc, mfaHandler, opts.SecureCookie, opts.TrustedProxies)

	resRepo := accessrepo.NewResourceRepository(committer)
	grantRepo := accessrepo.NewGrantRepository(committer)
	resSvc := accessapp.NewResourceService(resRepo, grantRepo, committer, ids)
	grantSvc := accessapp.NewGrantService(resRepo, grantRepo, committer, clock)
	var isoReader accessapp.GatewayIsolationReader
	if pubCoord != nil {
		isoReader = pubCoord
	}
	simSvc := accessapp.NewSimulateService(grantRepo, isoReader, clock, nil, nil, nil)

	netRepo := netrepo.NewRepository(committer, bridge)
	ovpnSvc := netapp.NewOpenVPNConfigService(
		netRepo,
		committer,
		netadapter.NewOpenVPNConfigNormalizer(),
		testOVPNRuntimeBridge{opts: opts},
		netPub,
	)
	wgSvc := netapp.NewWireGuardConfigService(netRepo, committer, nil)
	siteSvc := netapp.NewSiteService(netRepo, netRepo, netsvc.NewTopologyValidator(), committer, ids)

	credBackend := credadapter.NewGatewayBackendAdapter(opts.Devices)
	credReadRepo := credadapter.NewDeviceReadRepositoryAdapter(committer, bridge, opts.DeviceCertExpiry)
	devSvc := credapp.NewDeviceService(credBackend, credReadRepo)
	siteCredSvc := credapp.NewSiteCredentialService(credBackend, credReadRepo, credadapter.NewWindowsBundleAdapter())

	rtQuery := testRuntimeQueryBridge{opts: opts}
	var expireFn func(context.Context, time.Time) (int, error)
	if opts.DB != nil {
		expireFn = func(ctx context.Context, now time.Time) (int, error) {
			return opts.DB.ExpireGrants(ctx, now)
		}
	}
	var revokeFn func(context.Context, string, string) error
	if opts.Devices != nil {
		revokeFn = opts.Devices.Revoke
	}
	var syncOVPN func(context.Context) error
	if opts.ReadConfig != nil {
		syncOVPN = ovpnSvc.SyncFromRuntime
	}
	rtSvc := gwapp.NewRuntimeService(
		rtQuery,
		gwadapter.NewRuntimeReadRepositoryAdapter(committer, bridge),
		pubCoord,
		gwapp.ReconcileCollaborators{
			MutationMu:             &mutationMu,
			PurgeExpiredSessions:   func(ctx context.Context) { _ = sessSvc.PurgeExpired(ctx) },
			PurgeExpiredChallenges: mfaSvc.PurgeExpiredChallenges,
			SyncOpenVPNConfig:      syncOVPN,
			ExpireGrants:           expireFn,
			RevokeDevice:           revokeFn,
			Alerts:                 alertSvc,
		},
	)

	var policyOverview accessapp.PortalPolicyOverviewReader
	if pubCoord != nil {
		policyOverview = pubCoord
	}
	portalSvc := accessapp.NewPortalViewService(
		accessrepo.NewPortalViewRepository(committer),
		auditSvc,
		dirSvc,
		policyOverview,
		devSvc,
	)

	var telemetry obsapp.LiveTelemetrySource
	if snapRepo != nil {
		telemetry = obsadapter.NewTelemetryCollector(committer, snapRepo, transport, planner, pubCoord, rtQuery, dirSvc)
	} else if opts.DB != nil {
		telemetry = obsadapter.NewTelemetryCollector(committer, gwrepo.NewSnapshotRepository(latestOnlyBackend{opts: opts}), nil, planner, nil, rtQuery, dirSvc)
	}

	h := router.New(router.Deps{
		Authenticator:         authFlowSvc,
		MutationMu:            &mutationMu,
		TrustedProxies:        opts.TrustedProxies,
		StaticDir:             opts.StaticDir,
		SessionHandler:        sessHandler,
		MFAHandler:            mfaHandler,
		OIDCHandler:           oidcHandler,
		AccountHandler:        idhandler.NewAccountHandler(accSvc),
		DirectoryHandler:      idhandler.NewDirectoryHandler(dirSvc),
		ResourceHandler:       accesshandler.NewResourceHandler(resSvc),
		GrantHandler:          accesshandler.NewGrantHandler(grantSvc),
		SimulateHandler:       accesshandler.NewSimulateHandler(simSvc),
		OpenVPNHandler:        nethandler.NewOpenVPNHandler(ovpnSvc),
		WireGuardHandler:      nethandler.NewWireGuardHandler(wgSvc),
		SiteHandler:           nethandler.NewSiteHandler(siteSvc),
		DeviceHandler:         credhandler.NewDeviceHandler(devSvc),
		SiteCredentialHandler: credhandler.NewSiteCredentialHandler(siteCredSvc),
		PublishHandler:        pubHandler,
		RuntimeHandler:        gwhandler.NewRuntimeHandler(rtSvc),
		AuditHandler:          obshandler.NewAuditHandler(auditSvc),
		AlertHandler:          obshandler.NewAlertHandler(alertSvc),
		HistoryMetricsHandler: histHandler,
		StateHandler:          statehandler.NewHandler(portalSvc),
	})

	return &testApp{
		options:               opts,
		handler:               h,
		sessionService:        sessSvc,
		directoryService:      dirSvc,
		openVPNService:        ovpnSvc,
		publishCoordinator:    pubCoord,
		runtimeService:        rtSvc,
		historyMetricsService: histSvc,
		historyMetricsHandler: histHandler,
		telemetry:             telemetry,
	}
}

type latestOnlyBackend struct {
	opts *Options
}

func (b latestOnlyBackend) Latest(ctx context.Context) (gateway.Snapshot, error) {
	return b.opts.DB.Latest(ctx)
}

func (b latestOnlyBackend) Policy(context.Context, uint64) (gateway.Snapshot, error) {
	return gateway.Snapshot{}, nil
}

// Keep unused valueobject import anchored if needed.
var _ valueobject.VPNProtocol
