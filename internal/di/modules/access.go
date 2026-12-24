package modules

import (
	"context"

	"github.com/google/wire"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	accessrepoContract "github.com/goairix/openvpn/internal/domain/access/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	accesshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/access"
	statehandler "github.com/goairix/openvpn/internal/interfaces/http/handler/state"
)

type storeAuditRecorder struct {
	db *store.Store
}

func (r storeAuditRecorder) RecordAudit(ctx context.Context, actor, action string) error {
	return r.db.Record(ctx, actor, action)
}

// ProvideResourceRepository constructs the resource repository over PolicyCommitter.
func ProvideResourceRepository(committer *uow.PolicyCommitter) accessrepoContract.ResourceRepository {
	return accessrepo.NewResourceRepository(committer)
}

// ProvideGrantRepository constructs the grant repository over PolicyCommitter.
func ProvideGrantRepository(committer *uow.PolicyCommitter) accessrepoContract.GrantRepository {
	return accessrepo.NewGrantRepository(committer)
}

// ProvideGovernanceRepository constructs the resource group and access template repository over PolicyCommitter.
func ProvideGovernanceRepository(committer *uow.PolicyCommitter) accessrepoContract.GovernanceRepository {
	return accessrepo.NewGovernanceRepository(committer)
}

// ProvidePortalViewRepository constructs the portal read-model repository over PolicyCommitter.
func ProvidePortalViewRepository(committer *uow.PolicyCommitter) accessrepoContract.PortalViewRepository {
	return accessrepo.NewPortalViewRepository(committer)
}

// ProvideGeoIPRepository constructs the offline GeoIP SQL repository.
func ProvideGeoIPRepository(db *store.Store) accessrepoContract.GeoIPRepository {
	return accessrepo.NewGeoIPRepository(db)
}

// ProvideFQDNRepository constructs the FQDN resolution SQL + statedoc repository.
func ProvideFQDNRepository(db *store.Store, committer *uow.PolicyCommitter) accessrepoContract.FQDNRepository {
	return accessrepo.NewFQDNRepository(db, committer)
}

// ProvideFQDNResolverService constructs the asynchronous FQDN domain resource resolver.
func ProvideFQDNResolverService(
	repo accessrepoContract.FQDNRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	db *store.Store,
	clock sharedport.Clock,
	mgmt *legacyapp.Service,
	coordinator *gwapp.PublishCoordinator,
) *accessapp.FQDNResolverService {
	return accessapp.NewFQDNResolverService(
		repo,
		policyUOW,
		storeAuditRecorder{db: db},
		clock,
		nil,
		mgmt.SyncDynamicPolicy,
		func(ctx context.Context) {
			if coordinator != nil {
				_ = coordinator.Publish(ctx)
			}
		},
	)
}

// ProvideAccessRequestRepository constructs the JIT access request SQL repository.
func ProvideAccessRequestRepository(db *store.Store) accessrepoContract.AccessRequestRepository {
	return accessrepo.NewAccessRequestRepository(db)
}

// ProvideRequestCatalogRepository constructs the read-only JIT target catalog repository.
func ProvideRequestCatalogRepository(committer *uow.PolicyCommitter) accessrepoContract.RequestCatalogRepository {
	return accessrepo.NewRequestCatalogRepository(committer)
}

// ProvideAccessRequestService constructs the JIT request & approval service.
func ProvideAccessRequestService(
	requests accessrepoContract.AccessRequestRepository,
	catalog accessrepoContract.RequestCatalogRepository,
	governance accessrepoContract.GovernanceRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	db *store.Store,
	alerts *obsapp.AlertService,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *accessapp.AccessRequestService {
	return accessapp.NewAccessRequestService(requests, catalog, governance, policyUOW, storeAuditRecorder{db: db}, alerts, ids, clock)
}

// ProvideReviewRepository constructs the periodic access recertification SQL repository.
func ProvideReviewRepository(db *store.Store) accessrepoContract.ReviewRepository {
	return accessrepo.NewReviewRepository(db)
}

// ProvideReviewService constructs the periodic access recertification service.
func ProvideReviewService(
	reviews accessrepoContract.ReviewRepository,
	catalog accessrepoContract.RequestCatalogRepository,
	grants *accessapp.GrantService,
	db *store.Store,
	alerts *obsapp.AlertService,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *accessapp.ReviewService {
	return accessapp.NewReviewService(reviews, catalog, grants, storeAuditRecorder{db: db}, alerts, ids, clock)
}

// ProvideGeoIPService constructs the lock-free offline GeoIP matcher service.
func ProvideGeoIPService(
	repo accessrepoContract.GeoIPRepository,
	db *store.Store,
	clock sharedport.Clock,
) *accessapp.GeoIPService {
	return accessapp.NewGeoIPService(repo, storeAuditRecorder{db: db}, clock)
}

// ProvideSimulateService constructs the read-only access simulator service.
func ProvideSimulateService(
	grants accessrepoContract.GrantRepository,
	coordinator *gwapp.PublishCoordinator,
	clock sharedport.Clock,
	geoip *accessapp.GeoIPService,
	stepup *authapp.StepUpService,
	fqdn *accessapp.FQDNResolverService,
) *accessapp.SimulateService {
	return accessapp.NewSimulateService(grants, coordinator, clock, geoip, stepup, fqdn)
}

// ProvideZTNARepository constructs the Clientless ZTNA app repository over PolicyCommitter.
func ProvideZTNARepository(committer *uow.PolicyCommitter) accessrepoContract.ZTNARepository {
	return accessrepo.NewZTNARepository(committer)
}

// ProvideZTNAService constructs the Clientless ZTNA management and authorization service.
func ProvideZTNAService(
	repo accessrepoContract.ZTNARepository,
	grants accessrepoContract.GrantRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
	geoip *accessapp.GeoIPService,
	stepup *authapp.StepUpService,
) *accessapp.ZTNAService {
	return accessapp.NewZTNAService(repo, grants, policyUOW, ids, clock, geoip, stepup)
}

// ProvidePortalViewService constructs the module-scoped management/personal/user view service.
func ProvidePortalViewService(
	repo accessrepoContract.PortalViewRepository,
	audit *obsapp.AuditService,
	dir *idapp.DirectoryService,
	coordinator *gwapp.PublishCoordinator,
	devices *credapp.DeviceService,
) *accessapp.PortalViewService {
	return accessapp.NewPortalViewService(repo, audit, dir, coordinator, devices)
}

// AccessModuleSet wires resources, grants, policy simulation, and portal read views.
var AccessModuleSet = wire.NewSet(
	ProvideResourceRepository,
	ProvideGrantRepository,
	ProvideGovernanceRepository,
	ProvideGeoIPRepository,
	ProvideFQDNRepository,
	ProvideAccessRequestRepository,
	ProvideRequestCatalogRepository,
	ProvideReviewRepository,
	ProvidePortalViewRepository,
	accessapp.NewResourceService,
	accesshandler.NewResourceHandler,
	ProvideFQDNResolverService,
	accesshandler.NewFQDNHandler,
	accessapp.NewGovernanceService,
	accesshandler.NewGovernanceHandler,
	ProvideGeoIPService,
	accesshandler.NewGeoIPHandler,
	ProvideAccessRequestService,
	accesshandler.NewAccessRequestHandler,
	ProvideReviewService,
	accesshandler.NewReviewHandler,
	accessapp.NewGrantService,
	accesshandler.NewGrantHandler,
	ProvideSimulateService,
	accesshandler.NewSimulateHandler,
	ProvideZTNARepository,
	ProvideZTNAService,
	accesshandler.NewZTNAHandler,
	ProvidePortalViewService,
	statehandler.NewHandler,
)
