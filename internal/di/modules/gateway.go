package modules

import (
	"context"
	"sync"
	"time"

	"github.com/google/wire"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/di/provider"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepoContract "github.com/goairix/openvpn/internal/domain/gateway/repository"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	gwadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/gateway"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	gwrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/gateway"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/credential"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
	gwhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/gateway"
)

// ProvidePolicySnapshotRepository binds the SQL store to gateway PolicySnapshotRepository.
func ProvidePolicySnapshotRepository(db *store.Store) gwrepoContract.PolicySnapshotRepository {
	return gwrepo.NewSnapshotRepository(db)
}

// ProvideGatewayTransport wraps the Unix socket client as a domain GatewayTransport.
func ProvideGatewayTransport(client *dataplane.Client) gwport.GatewayTransport {
	return gwadapter.NewSocketTransportAdapter(client)
}

// ProvideRevocationPlanner constructs the pure revocation/confirmation domain service.
func ProvideRevocationPlanner() *gwsvc.RevocationPlanner {
	return gwsvc.NewRevocationPlanner()
}

// ProvidePublishCoordinator constructs the single serialized gateway policy publisher.
func ProvidePublishCoordinator(
	repo gwrepoContract.PolicySnapshotRepository,
	transport gwport.GatewayTransport,
	planner *gwsvc.RevocationPlanner,
	metrics *obsapp.HistoryMetricsService,
	alerts *obsapp.AlertService,
	cluster *gwapp.GatewayClusterService,
) *gwapp.PublishCoordinator {
	c := gwapp.NewPublishCoordinator(repo, transport, planner, metrics, alerts)
	c.SetClusterProvider(cluster)
	return c
}

// ProvideClusterRepository constructs the multi-gateway cluster repository.
func ProvideClusterRepository(db *store.Store, committer *uow.PolicyCommitter) gwrepoContract.ClusterRepository {
	return gwrepo.NewClusterRepository(db, committer)
}

// ProvideGatewayClusterService constructs the multi-gateway registry and mTLS enrollment service.
func ProvideGatewayClusterService(
	cfg provider.AdminConfig,
	repo gwrepoContract.ClusterRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	cipher sharedport.SecretCipher,
	defaultTransport gwport.GatewayTransport,
	db *store.Store,
	alerts *obsapp.AlertService,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *gwapp.GatewayClusterService {
	return gwapp.NewGatewayClusterService(
		repo,
		policyUOW,
		cipher,
		gwadapter.NewMTLSFactoryAdapter(),
		defaultTransport,
		cfg.GatewaySocket,
		storeAuditRecorder{db: db},
		alerts,
		ids,
		clock,
	)
}

// ProvideRuntimeQueryPort wraps gateway RPC clients behind gwport.RuntimeQueryPort.
func ProvideRuntimeQueryPort(
	gw *dataplane.Client,
	vpnClient vpn.Client,
	wgClient wireguard.Client,
) gwport.RuntimeQueryPort {
	return &gwadapter.RuntimeQueryAdapter{
		SessionsFn:       vpnClient.Sessions,
		DisconnectFn:     vpnClient.Disconnect,
		WireGuardPeersFn: wgClient.Peers,
		DiagnosticsFn: func(ctx context.Context) (gatewayruntime.Diagnostics, error) {
			return gatewayruntime.ReadDiagnostics(ctx, gw)
		},
	}
}

// ProvideRuntimeReadRepository builds the runtime metadata reader over PolicyCommitter.
func ProvideRuntimeReadRepository(
	committer *uow.PolicyCommitter,
	mgmt *legacyapp.Service,
) gwport.RuntimeReadRepository {
	return gwadapter.NewRuntimeReadRepositoryAdapter(committer, mgmt)
}

// ProvideReconcileCollaborators wires periodic maintenance hooks for RuntimeService.Reconcile.
func ProvideReconcileCollaborators(
	mutationMu *sync.Mutex,
	mgmt *legacyapp.Service,
	geoip *accessapp.GeoIPService,
	fqdn *accessapp.FQDNResolverService,
	siteHA *netapp.SiteHAService,
	cluster *gwapp.GatewayClusterService,
	stepup *authapp.StepUpService,
	sessions *authapp.SessionService,
	mfa *authapp.MFAService,
	ovpn *netapp.OpenVPNConfigService,
	grants *accessapp.GrantService,
	accessReqs *accessapp.AccessRequestService,
	reviews *accessapp.ReviewService,
	devices *credential.Service,
	alerts *obsapp.AlertService,
) gwapp.ReconcileCollaborators {
	mgmt.SetDynamicProvider(func(ctx context.Context) legacyapp.DynamicPolicyInputs {
		activeStepUp, _ := stepup.ActiveMap(ctx)
		resolvedDomains, _ := fqdn.ActiveResolvedMap(ctx)
		return legacyapp.DynamicPolicyInputs{
			ActiveStepUp:    activeStepUp,
			ResolvedDomains: resolvedDomains,
			ActiveHASites:   siteHA.ActiveMap(),
			CountryLookup:   geoip.Lookup,
		}
	})
	return gwapp.ReconcileCollaborators{
		MutationMu: mutationMu,
		PurgeExpiredSessions: func(ctx context.Context) {
			_ = sessions.PurgeExpired(ctx)
			stepup.PurgeExpired(ctx)
		},
		PurgeExpiredChallenges:   mfa.PurgeExpiredChallenges,
		HasSourceConditionGrants: mgmt.HasSourceConditionGrants,
		UpdateDeviceEndpoints:    mgmt.UpdateDeviceEndpoints,
		SyncOpenVPNConfig:        ovpn.SyncFromRuntime,
		ExpireGrants:             grants.Expire,
		ExpirePendingRequests:    accessReqs.ExpirePending,
		ProcessReviewSchedule: func(ctx context.Context, now time.Time) (int, error) {
			return reviews.ProcessSchedule(ctx, now, false)
		},
		ReconcileSiteHA:     siteHA.ReconcileHealth,
		ProbeRemoteGateways: cluster.ProbeRemoteGateways,
		SyncDynamicPolicy: func(ctx context.Context) (bool, uint64, error) {
			return mgmt.SyncDynamicPolicy(ctx, "system", "reconcile")
		},
		RevokeDevice: devices.Revoke,
		Alerts:       alerts,
	}
}

// GatewayModuleSet wires policy publication, failure isolation, live runtime queries, and reconciliation.
var GatewayModuleSet = wire.NewSet(
	ProvidePolicySnapshotRepository,
	ProvideGatewayTransport,
	ProvideRevocationPlanner,
	ProvideClusterRepository,
	ProvideGatewayClusterService,
	ProvidePublishCoordinator,
	gwhandler.NewPublishHandler,
	gwhandler.NewClusterHandler,
	ProvideRuntimeQueryPort,
	ProvideRuntimeReadRepository,
	ProvideReconcileCollaborators,
	gwapp.NewRuntimeService,
	gwhandler.NewRuntimeHandler,
)
