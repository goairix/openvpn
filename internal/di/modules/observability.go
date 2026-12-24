// Package modules defines per-bounded-context Wire provider sets for control-plane assembly.
package modules

import (
	"github.com/google/wire"

	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	obsrepoContract "github.com/goairix/openvpn/internal/domain/observability/repository"
	obssvc "github.com/goairix/openvpn/internal/domain/observability/service"
	obsadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/observability"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
	obshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/observability"
)

// ProvideAuditRepository constructs the audit log repository over the transactional store facade.
func ProvideAuditRepository(mgmt *legacyapp.Service) obsrepoContract.AuditRepository {
	return obsrepo.NewAuditRepository(mgmt)
}

// ProvideAuditFormatter constructs the pure audit formatting domain service.
func ProvideAuditFormatter() *obssvc.AuditFormatter {
	return obssvc.NewAuditFormatter()
}

// ProvideAlertConfigRepository constructs the alert webhook repository.
func ProvideAlertConfigRepository(committer *uow.PolicyCommitter) obsrepoContract.AlertConfigRepository {
	return obsrepo.NewAlertConfigRepository(committer)
}

// ProvideWebhookDispatcher constructs the webhook transport adapter.
func ProvideWebhookDispatcher(notifier *notify.Dispatcher) obsport.AlertDispatcher {
	return obsadapter.NewWebhookDispatcherAdapter(notifier)
}

// ProvideSessionHistoryRepository constructs the session history repository over the SQL store.
func ProvideSessionHistoryRepository(db *store.Store) obsrepoContract.SessionHistoryRepository {
	return obsrepo.NewSessionHistoryRepository(db)
}

// ProvideHistoryMetricsService constructs the HistoryMetricsService (telemetry source is supplied at loop runtime to keep DI acyclic).
func ProvideHistoryMetricsService(repo obsrepoContract.SessionHistoryRepository) *obsapp.HistoryMetricsService {
	return obsapp.NewHistoryMetricsService(repo, nil)
}

// ProvideTelemetryCollector constructs the live telemetry collector aggregating control-plane and gateway state.
func ProvideTelemetryCollector(
	committer *uow.PolicyCommitter,
	snapshots gwrepo.PolicySnapshotRepository,
	transport gwport.GatewayTransport,
	planner *gwsvc.RevocationPlanner,
	coordinator *gwapp.PublishCoordinator,
	runtime gwport.RuntimeQueryPort,
	directory *idapp.DirectoryService,
) obsapp.LiveTelemetrySource {
	return obsadapter.NewTelemetryCollector(committer, snapshots, transport, planner, coordinator, runtime, directory)
}

// ObservabilityModuleSet wires audit, alert, session history, and Prometheus metrics components.
var ObservabilityModuleSet = wire.NewSet(
	ProvideAuditRepository,
	ProvideAuditFormatter,
	obsapp.NewAuditService,
	obshandler.NewAuditHandler,
	ProvideAlertConfigRepository,
	ProvideWebhookDispatcher,
	obsapp.NewAlertService,
	obshandler.NewAlertHandler,
	ProvideSessionHistoryRepository,
	ProvideHistoryMetricsService,
	obshandler.NewHistoryMetricsHandler,
	ProvideTelemetryCollector,
)
