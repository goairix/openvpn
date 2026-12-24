package router_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	authsvc "github.com/goairix/openvpn/internal/domain/auth/service"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	netsvc "github.com/goairix/openvpn/internal/domain/network/service"
	obssvc "github.com/goairix/openvpn/internal/domain/observability/service"
	authadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/auth"
	credadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/credential"
	gwadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/gateway"
	idadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/identity"
	netadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/network"
	obsadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/observability"
	sharedadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/shared"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	authrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/auth"
	gwrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/gateway"
	idrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/identity"
	netrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/network"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/auth"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/directory"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
	accesshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/access"
	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
	credhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/credential"
	gwhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/gateway"
	idhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/identity"
	nethandler "github.com/goairix/openvpn/internal/interfaces/http/handler/network"
	obshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/observability"
	statehandler "github.com/goairix/openvpn/internal/interfaces/http/handler/state"
	"github.com/goairix/openvpn/internal/interfaces/http/router"
)

func buildTestRouter(t *testing.T) (http.Handler, *legacyapp.Service) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, filepath.Join(t.TempDir(), "router.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	mgmt := legacyapp.New(db)
	if err := mgmt.BootstrapAdmin(ctx, "admin", "admin-password-1"); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	resAdmin, err := mgmt.CreateAccount(ctx, "local:admin", "resadmin", "Resource Admin", "res-password-123")
	if err != nil {
		t.Fatalf("create resadmin: %v", err)
	}
	enabled := true
	isAdmin := true
	if err := mgmt.UpdateAccount(ctx, "local:admin", resAdmin.ID, &enabled, &isAdmin); err != nil {
		t.Fatalf("promote resadmin: %v", err)
	}
	if err := mgmt.SetAdminModules(ctx, "local:admin", resAdmin.ID, []domain.Module{domain.ModuleResources}); err != nil {
		t.Fatalf("grant ModuleResources: %v", err)
	}

	committer := uow.NewStateUpdaterCommitter(mgmt)
	cipher := sharedadapter.NewSecretCipher(nil)
	clock := sharedadapter.NewSystemClock()
	ids := sharedadapter.NewCryptoIDGenerator()
	limiter := authsvc.NewLoginGuard()
	hasher := idadapter.NewBcryptHasher()
	pwPolicy := idsvc.NewPasswordPolicyService()
	var mutationMu sync.Mutex

	sessSvc := authapp.NewSessionService(authrepo.NewSessionRepository(db), ids, clock)
	settingsRepo := authrepo.NewAuthSettingsRepository(committer, mgmt, directory.LDAP{})
	mfaSvc := authapp.NewMFAService(
		authrepo.NewMFARepository(db),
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
	mfaHandler := authhandler.NewMFAHandler(mfaSvc, false)
	oidcClient := auth.NewOIDCClient(auth.NetGuardOptions{AllowPrivate: true})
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
	oidcHandler := authhandler.NewOIDCHandler(oidcSvc, mfaHandler, false)

	notifier := notify.NewDispatcher(auth.NetGuardOptions{AllowPrivate: true})
	auditSvc := obsapp.NewAuditService(obsrepo.NewAuditRepository(mgmt), obssvc.NewAuditFormatter())
	alertSvc := obsapp.NewAlertService(
		obsrepo.NewAlertConfigRepository(committer),
		committer,
		obsadapter.NewWebhookDispatcherAdapter(notifier),
		cipher,
		ids,
		clock,
	)
	histSvc := obsapp.NewHistoryMetricsService(obsrepo.NewSessionHistoryRepository(db), nil)

	userRepo := idrepo.NewUserRepository(committer)
	dirSvc := idapp.NewDirectoryService(
		idrepo.NewDirectoryRepository(committer, directory.LDAP{}),
		userRepo,
		committer,
		idsvc.NewDirectorySyncPlanner(),
		idadapter.NewLDAPAdapter(),
		cipher,
		clock,
		sessSvc,
		mfaSvc,
		nil,
		nil,
		nil,
		&mutationMu,
	)
	accSvc := idapp.NewAccountService(
		userRepo,
		committer,
		idsvc.NewAccessControlService(),
		pwPolicy,
		hasher,
		sessSvc,
		mfaSvc,
		nil,
		nil,
		nil,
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
	sessHandler := authhandler.NewSessionHandler(authFlowSvc, mfaHandler, false, nil)

	resRepo := accessrepo.NewResourceRepository(committer)
	grantRepo := accessrepo.NewGrantRepository(committer)
	resSvc := accessapp.NewResourceService(resRepo, grantRepo, committer, ids)
	grantSvc := accessapp.NewGrantService(resRepo, grantRepo, committer, clock)
	simSvc := accessapp.NewSimulateService(grantRepo, nil, clock, nil, nil, nil)

	netRepo := netrepo.NewRepository(committer, mgmt)
	ovpnSvc := netapp.NewOpenVPNConfigService(netRepo, committer, netadapter.NewOpenVPNConfigNormalizer(), nil, nil)
	wgSvc := netapp.NewWireGuardConfigService(netRepo, committer, nil)
	siteSvc := netapp.NewSiteService(netRepo, netRepo, netsvc.NewTopologyValidator(), committer, ids)

	credReadRepo := credadapter.NewDeviceReadRepositoryAdapter(committer, mgmt, nil)
	devSvc := credapp.NewDeviceService(nil, credReadRepo)
	siteCredSvc := credapp.NewSiteCredentialService(nil, credReadRepo, credadapter.NewWindowsBundleAdapter())

	snapRepo := gwrepo.NewSnapshotRepository(db)
	pubCoord := gwapp.NewPublishCoordinator(snapRepo, nil, gwsvc.NewRevocationPlanner(), histSvc, nil)
	rtSvc := gwapp.NewRuntimeService(
		&gwadapter.RuntimeQueryAdapter{},
		gwadapter.NewRuntimeReadRepositoryAdapter(committer, mgmt),
		pubCoord,
		gwapp.ReconcileCollaborators{MutationMu: &mutationMu},
	)

	portalSvc := accessapp.NewPortalViewService(
		accessrepo.NewPortalViewRepository(committer),
		auditSvc,
		dirSvc,
		nil,
		devSvc,
	)

	h := router.New(router.Deps{
		Authenticator:         authFlowSvc,
		MutationMu:            &mutationMu,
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
		PublishHandler:        gwhandler.NewPublishHandler(pubCoord),
		RuntimeHandler:        gwhandler.NewRuntimeHandler(rtSvc),
		AuditHandler:          obshandler.NewAuditHandler(auditSvc),
		AlertHandler:          obshandler.NewAlertHandler(alertSvc),
		HistoryMetricsHandler: obshandler.NewHistoryMetricsHandler(histSvc),
		StateHandler:          statehandler.NewHandler(portalSvc),
	})
	return h, mgmt
}

func TestStateEndpointScopedByGrantedModules(t *testing.T) {
	h, _ := buildTestRouter(t)

	// Login as limited resource admin.
	body, _ := json.Marshal(map[string]string{"Username": "resadmin", "Password": "res-password-123"})
	loginReq := httptest.NewRequest(http.MethodPost, "/api/session", bytes.NewReader(body))
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login failed: %d %s", loginRec.Code, loginRec.Body.String())
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatalf("expected session cookie")
	}

	// GET /api/state should only include ModuleResources slices and omit Instance, WireGuard, Devices, Audit.
	stateReq := httptest.NewRequest(http.MethodGet, "/api/state", nil)
	for _, c := range cookies {
		stateReq.AddCookie(c)
	}
	stateRec := httptest.NewRecorder()
	h.ServeHTTP(stateRec, stateReq)
	if stateRec.Code != http.StatusOK {
		t.Fatalf("GET /api/state failed: %d %s", stateRec.Code, stateRec.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(stateRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode state: %v", err)
	}
	if _, hasAudit := payload["Audit"]; hasAudit {
		t.Fatalf("resource-only admin must not receive Audit in /api/state")
	}
	if _, hasDir := payload["DirectoryConfigured"]; hasDir {
		t.Fatalf("resource-only admin must not receive DirectoryConfigured in /api/state")
	}
	data, _ := payload["Data"].(map[string]any)
	for _, forbidden := range []string{"Instance", "WireGuard", "Devices"} {
		if _, ok := data[forbidden]; ok {
			t.Fatalf("resource-only admin must not receive %q in /api/state Data", forbidden)
		}
	}
	users, _ := data["Users"].([]any)
	if len(users) < 2 {
		t.Fatalf("expected clipped user selectors for resource admin, got %v", users)
	}
	firstUser, _ := users[0].(map[string]any)
	if _, hasAdminField := firstUser["Admin"]; hasAdminField {
		t.Fatalf("resource-only admin must receive minimal user selector without Admin/RBAC fields, got %+v", firstUser)
	}

	// Accessing unauthorized module endpoint GET /api/audit must return 403.
	auditReq := httptest.NewRequest(http.MethodGet, "/api/audit", nil)
	for _, c := range cookies {
		auditReq.AddCookie(c)
	}
	auditRec := httptest.NewRecorder()
	h.ServeHTTP(auditRec, auditReq)
	if auditRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on unauthorized GET /api/audit, got %d", auditRec.Code)
	}
}

func TestLocalLoginCaseInsensitiveUsername(t *testing.T) {
	h, _ := buildTestRouter(t)
	body, _ := json.Marshal(map[string]string{"Username": "  ResAdmin  ", "Password": "res-password-123"})
	req := httptest.NewRequest(http.MethodPost, "/api/session", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected mixed-case local login to succeed, got %d %s", rec.Code, rec.Body.String())
	}
}
