// Package modules defines per-bounded-context Wire provider sets for control-plane assembly.
package modules

import (
	"context"

	"github.com/google/wire"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/di/provider"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	obsrepoContract "github.com/goairix/openvpn/internal/domain/observability/repository"
	obssvc "github.com/goairix/openvpn/internal/domain/observability/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
	obsadapter "github.com/goairix/openvpn/internal/infrastructure/adapter/observability"
	legacyapp "github.com/goairix/openvpn/internal/infrastructure/persistence/facade"
	obsrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/observability"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/syslog"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/sysmetrics"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/dnsproxy"
	dataplane "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/flowlog"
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

type gatewayFlowReaderAdapter struct {
	gw *dataplane.Client
}

func (a gatewayFlowReaderAdapter) FetchFlows(ctx context.Context, afterSeq uint64, limit int) ([]obsmodel.GatewayFlowEvent, uint64, error) {
	events, nextSeq, err := flowlog.Fetch(ctx, a.gw, afterSeq, limit)
	if err != nil {
		return nil, afterSeq, err
	}
	out := make([]obsmodel.GatewayFlowEvent, len(events))
	for i, ev := range events {
		out[i] = obsmodel.GatewayFlowEvent{
			Seq:         ev.Seq,
			BucketStart: ev.BucketStart,
			Action:      ev.Action,
			Protocol:    ev.Protocol,
			SrcIP:       ev.SrcIP.String(),
			DstIP:       ev.DstIP.String(),
			DstPort:     ev.DstPort,
			Hits:        ev.Hits,
			FirstSeen:   ev.FirstSeen,
			LastSeen:    ev.LastSeen,
		}
	}
	return out, nextSeq, nil
}

// ProvideFlowLogRepository constructs the connection flow log repository.
func ProvideFlowLogRepository(db *store.Store, committer *uow.PolicyCommitter) obsrepoContract.FlowLogRepository {
	return obsrepo.NewFlowLogRepository(db, committer)
}

// ProvideFlowLogService constructs the connection flow log collection and query service.
func ProvideFlowLogService(
	repo obsrepoContract.FlowLogRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	gw *dataplane.Client,
	clock sharedport.Clock,
) *obsapp.FlowLogService {
	return obsapp.NewFlowLogService(repo, policyUOW, gatewayFlowReaderAdapter{gw: gw}, clock)
}

type gatewayDNSReaderAdapter struct {
	gw *dataplane.Client
}

func (a gatewayDNSReaderAdapter) FetchDNSLogs(ctx context.Context, afterSeq uint64, limit int) ([]obsmodel.GatewayDNSEvent, uint64, error) {
	events, nextSeq, err := dnsproxy.Fetch(ctx, a.gw, afterSeq, limit)
	if err != nil {
		return nil, afterSeq, err
	}
	out := make([]obsmodel.GatewayDNSEvent, len(events))
	for i, ev := range events {
		out[i] = obsmodel.GatewayDNSEvent{
			Seq:         ev.Seq,
			BucketStart: ev.BucketStart,
			SrcIP:       ev.SrcIP.String(),
			QName:       ev.QName,
			QType:       ev.QType,
			Action:      ev.Action,
			Answer:      ev.Answer,
			Hits:        ev.Hits,
			FirstSeen:   ev.FirstSeen,
			LastSeen:    ev.LastSeen,
		}
	}
	return out, nextSeq, nil
}

// ProvideDNSLogRepository constructs the gateway DNS proxy config and DNS audit log repository.
func ProvideDNSLogRepository(db *store.Store, committer *uow.PolicyCommitter) obsrepoContract.DNSLogRepository {
	return obsrepo.NewDNSLogRepository(db, committer)
}

// ProvideDNSProxyService constructs the gateway DNS proxy config and DNS log collection service.
func ProvideDNSProxyService(
	repo obsrepoContract.DNSLogRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	gw *dataplane.Client,
	clock sharedport.Clock,
) *obsapp.DNSProxyService {
	return obsapp.NewDNSProxyService(repo, policyUOW, gatewayDNSReaderAdapter{gw: gw}, clock)
}

// ProvideAnomalyRepository constructs the security anomaly repository.
func ProvideAnomalyRepository(db *store.Store, committer *uow.PolicyCommitter) obsrepoContract.AnomalyRepository {
	return obsrepo.NewAnomalyRepository(db, committer)
}

// ProvideAnomalyService constructs the behavioral anomaly detection & isolation service.
func ProvideAnomalyService(
	repo obsrepoContract.AnomalyRepository,
	flows obsrepoContract.FlowLogRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	db *store.Store,
	alerts *obsapp.AlertService,
	coordinator *gwapp.PublishCoordinator,
	geoip *accessapp.GeoIPService,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *obsapp.AnomalyService {
	return obsapp.NewAnomalyService(
		repo,
		flows,
		policyUOW,
		storeAuditRecorder{db: db},
		alerts,
		coordinator,
		geoip.Lookup,
		ids,
		clock,
	)
}

// ProvideBackupRepository constructs the encrypted backup & DR repository.
func ProvideBackupRepository(db *store.Store, committer *uow.PolicyCommitter) obsrepoContract.BackupRepository {
	return obsrepo.NewBackupRepository(db, committer)
}

// ProvideBackupEngine adapts pkg/backup and gateway /backup/pki to obsapp.BackupEngine.
func ProvideBackupEngine(gw *dataplane.Client) obsapp.BackupEngine {
	return obsadapter.NewBackupEngineAdapter(gw)
}

// ProvideBackupService constructs the encrypted local/S3 backup & retention service.
func ProvideBackupService(
	repo obsrepoContract.BackupRepository,
	policyUOW sharedport.PolicyUnitOfWork,
	cipher sharedport.SecretCipher,
	engine obsapp.BackupEngine,
	db *store.Store,
	alerts *obsapp.AlertService,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *obsapp.BackupService {
	return obsapp.NewBackupService(repo, policyUOW, cipher, engine, storeAuditRecorder{db: db}, alerts, ids, clock)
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

// ProvideSyslogRepository constructs the Syslog SIEM configuration repository.
func ProvideSyslogRepository(committer *uow.PolicyCommitter) obsrepoContract.SyslogRepository {
	return obsrepo.NewSyslogRepository(committer)
}

// ProvideSyslogDispatcher constructs the bounded asynchronous RFC 5424 Syslog dispatcher.
func ProvideSyslogDispatcher() *syslog.Dispatcher {
	return syslog.NewDispatcher()
}

// ProvideSyslogSink binds *syslog.Dispatcher to obsport.SyslogSink.
func ProvideSyslogSink(d *syslog.Dispatcher) obsport.SyslogSink {
	return d
}

// ProvideHostMetricsCollector constructs the cross-platform host & process metrics sampler.
func ProvideHostMetricsCollector(cfg provider.AdminConfig) *sysmetrics.Collector {
	path := cfg.DatabasePath
	if cfg.Driver == "postgres" || path == "" {
		path = "."
	}
	return sysmetrics.NewCollector(path)
}

// ProvideHostMetricsReader binds *sysmetrics.Collector to obsport.HostMetricsReader.
func ProvideHostMetricsReader(c *sysmetrics.Collector) obsport.HostMetricsReader {
	return c
}

type gatewayNetMetricsAdapter struct {
	gw *dataplane.Client
}

func (a gatewayNetMetricsAdapter) ReadGatewayNetwork(ctx context.Context) (obsmodel.GatewayNetworkOverlay, error) {
	return gatewayruntime.ReadNetMetrics(ctx, a.gw)
}

// ProvideGatewayNetMetricsReader binds the gateway Unix socket client to obsport.GatewayNetMetricsReader.
func ProvideGatewayNetMetricsReader(gw *dataplane.Client) obsport.GatewayNetMetricsReader {
	return gatewayNetMetricsAdapter{gw: gw}
}

type gatewayServiceLogReaderAdapter struct {
	gw *dataplane.Client
}

func (a gatewayServiceLogReaderAdapter) ReadServiceLogs(ctx context.Context, query obsmodel.ServiceLogQuery) (obsmodel.ServiceLogsResult, error) {
	if a.gw != nil {
		res, err := gatewayruntime.ReadServiceLogs(ctx, a.gw, query)
		if err == nil && (res.Available || query.Service != "openvpn-admin") {
			return res, nil
		}
		if query.Service != "openvpn-admin" {
			return res, err
		}
	}
	// Fallback for openvpn-admin when journald/gateway socket is unavailable (e.g. Docker or local dev).
	if query.Service == "openvpn-admin" {
		meta, _ := obsmodel.FindAllowedLogService("openvpn-admin")
		lines := gatewayruntime.AdminLogBuffer().Tail(query.Lines)
		entries := gatewayruntime.ParseAndRedactLogLines(lines)
		return obsmodel.ServiceLogsResult{
			Service:    meta.ID,
			Unit:       meta.Unit,
			Source:     "memory",
			Available:  true,
			Note:       "当前展示 openvpn-admin 进程内存缓冲日志（未检测到 systemd journald）",
			TotalLines: len(entries),
			Entries:    entries,
			Services:   obsmodel.AllowedLogServices(),
		}, nil
	}
	return obsmodel.ServiceLogsResult{}, nil
}

// ProvideServiceLogReader binds the privileged gateway log endpoint (with in-process fallback for openvpn-admin).
func ProvideServiceLogReader(gw *dataplane.Client) obsport.ServiceLogReader {
	return gatewayServiceLogReaderAdapter{gw: gw}
}

// ProvidePlatformOverviewSource constructs the RBAC-clipped platform service overview adapter.
func ProvidePlatformOverviewSource(
	committer *uow.PolicyCommitter,
	coordinator *gwapp.PublishCoordinator,
	runtime gwport.RuntimeQueryPort,
	directory *idapp.DirectoryService,
	anomalies obsrepoContract.AnomalyRepository,
	cluster gwrepo.ClusterRepository,
	requests accessrepo.AccessRequestRepository,
	reviews accessrepo.ReviewRepository,
	clock sharedport.Clock,
) obsport.PlatformOverviewSource {
	return obsadapter.NewPlatformOverviewAdapter(
		committer,
		coordinator,
		runtime,
		directory,
		anomalies,
		cluster,
		requests,
		reviews,
		clock,
	)
}

// ObservabilityModuleSet wires audit, alert, syslog, session history, overview, and Prometheus metrics components.
var ObservabilityModuleSet = wire.NewSet(
	ProvideAuditRepository,
	ProvideAuditFormatter,
	obsapp.NewAuditService,
	obshandler.NewAuditHandler,
	ProvideAlertConfigRepository,
	ProvideWebhookDispatcher,
	obsapp.NewAlertService,
	obshandler.NewAlertHandler,
	ProvideSyslogRepository,
	ProvideSyslogDispatcher,
	ProvideSyslogSink,
	obsapp.NewSyslogService,
	obshandler.NewSyslogHandler,
	ProvideSessionHistoryRepository,
	ProvideHistoryMetricsService,
	obshandler.NewHistoryMetricsHandler,
	ProvideFlowLogRepository,
	ProvideFlowLogService,
	obshandler.NewFlowHandler,
	ProvideDNSLogRepository,
	ProvideDNSProxyService,
	obshandler.NewDNSProxyHandler,
	ProvideAnomalyRepository,
	ProvideAnomalyService,
	obshandler.NewAnomalyHandler,
	ProvideBackupRepository,
	ProvideBackupEngine,
	ProvideBackupService,
	obshandler.NewBackupHandler,
	ProvideHostMetricsCollector,
	ProvideHostMetricsReader,
	ProvideGatewayNetMetricsReader,
	ProvidePlatformOverviewSource,
	obsapp.NewOverviewService,
	obshandler.NewOverviewHandler,
	ProvideServiceLogReader,
	obsapp.NewServiceLogService,
	obshandler.NewServiceLogHandler,
	ProvideTelemetryCollector,
)
