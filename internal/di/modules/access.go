package modules

import (
	"github.com/google/wire"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	accessrepoContract "github.com/goairix/openvpn/internal/domain/access/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	accessrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/access"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	accesshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/access"
	statehandler "github.com/goairix/openvpn/internal/interfaces/http/handler/state"
)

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

// ProvideSimulateService constructs the read-only access simulator service.
func ProvideSimulateService(
	grants accessrepoContract.GrantRepository,
	coordinator *gwapp.PublishCoordinator,
	clock sharedport.Clock,
) *accessapp.SimulateService {
	return accessapp.NewSimulateService(grants, coordinator, clock)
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
	ProvidePortalViewRepository,
	accessapp.NewResourceService,
	accesshandler.NewResourceHandler,
	accessapp.NewGovernanceService,
	accesshandler.NewGovernanceHandler,
	accessapp.NewGrantService,
	accesshandler.NewGrantHandler,
	ProvideSimulateService,
	accesshandler.NewSimulateHandler,
	ProvidePortalViewService,
	statehandler.NewHandler,
)
