// Package di assembles the openvpn-admin control plane via google/wire and manages startup rollback and graceful shutdown.
package di

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	netapp "github.com/goairix/openvpn/internal/application/network/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/di/provider"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/notify"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/snimux"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/syslog"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/sysmetrics"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/egressproxy"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/revtunnel"
	httpserver "github.com/goairix/openvpn/internal/infrastructure/server/http"
	obshandler "github.com/goairix/openvpn/internal/interfaces/http/handler/observability"
)

// AdminConfig aliases provider.AdminConfig as the public DI startup configuration contract.
type AdminConfig = provider.AdminConfig

// AdminApp holds the wired HTTP handler, background coordinators, listeners, and resource lifetime.
type AdminApp struct {
	Config                AdminConfig
	Handler               http.Handler
	Store                 *store.Store
	Runtime               *gwapp.RuntimeService
	Directory             *idapp.DirectoryService
	CloudDirectory        *idapp.CloudDirectoryService
	FQDNResolver          *accessapp.FQDNResolverService
	FlowLogs              *obsapp.FlowLogService
	DNSProxy              *obsapp.DNSProxyService
	Anomalies             *obsapp.AnomalyService
	Backups               *obsapp.BackupService
	HistoryMetrics        *obsapp.HistoryMetricsService
	HistoryMetricsHandler *obshandler.HistoryMetricsHandler
	HostMetrics           *sysmetrics.Collector
	Telemetry             obsapp.LiveTelemetrySource
	Alerts                *obsapp.AlertService
	Syslog                *obsapp.SyslogService
	SyslogDispatcher      *syslog.Dispatcher
	Notifier              *notify.Dispatcher
	EdgeMux               *netapp.EdgeMuxService
	EdgeTunnel            *netapp.EdgeTunnelService
	RevTunnelHub          *revtunnel.Hub
	ManagedProxy          *netapp.ManagedProxyService
	ManagedProxyServer    *egressproxy.Server
	SDWAN                 *netapp.SDWANService
	GatewayClient         *firewall.Client
	MetricsToken          string
	MetricsListener       provider.MetricsListener
	owner                 *provider.Lifetime
}

// NewAdminApp constructs AdminApp from Wire-injected components.
func NewAdminApp(
	cfg AdminConfig,
	handler http.Handler,
	db *store.Store,
	runtime *gwapp.RuntimeService,
	directory *idapp.DirectoryService,
	cloudDirectory *idapp.CloudDirectoryService,
	fqdnResolver *accessapp.FQDNResolverService,
	flowLogs *obsapp.FlowLogService,
	dnsProxy *obsapp.DNSProxyService,
	anomalies *obsapp.AnomalyService,
	backups *obsapp.BackupService,
	historyMetrics *obsapp.HistoryMetricsService,
	historyMetricsHandler *obshandler.HistoryMetricsHandler,
	hostMetrics *sysmetrics.Collector,
	telemetry obsapp.LiveTelemetrySource,
	alerts *obsapp.AlertService,
	syslogSvc *obsapp.SyslogService,
	syslogDisp *syslog.Dispatcher,
	notifier *notify.Dispatcher,
	edgeMux *netapp.EdgeMuxService,
	edgeTunnel *netapp.EdgeTunnelService,
	revHub *revtunnel.Hub,
	managedProxy *netapp.ManagedProxyService,
	managedProxySrv *egressproxy.Server,
	sdwan *netapp.SDWANService,
	gwClient *firewall.Client,
	metricsToken provider.MetricsToken,
	metricsListener provider.MetricsListener,
	owner *provider.Lifetime,
) *AdminApp {
	return &AdminApp{
		Config:                cfg,
		Handler:               handler,
		Store:                 db,
		Runtime:               runtime,
		Directory:             directory,
		CloudDirectory:        cloudDirectory,
		FQDNResolver:          fqdnResolver,
		FlowLogs:              flowLogs,
		DNSProxy:              dnsProxy,
		Anomalies:             anomalies,
		Backups:               backups,
		HistoryMetrics:        historyMetrics,
		HistoryMetricsHandler: historyMetricsHandler,
		HostMetrics:           hostMetrics,
		Telemetry:             telemetry,
		Alerts:                alerts,
		Syslog:                syslogSvc,
		SyslogDispatcher:      syslogDisp,
		Notifier:              notifier,
		EdgeMux:               edgeMux,
		EdgeTunnel:            edgeTunnel,
		RevTunnelHub:          revHub,
		ManagedProxy:          managedProxy,
		ManagedProxyServer:    managedProxySrv,
		SDWAN:                 sdwan,
		GatewayClient:         gwClient,
		MetricsToken:          string(metricsToken),
		MetricsListener:       metricsListener,
		owner:                 owner,
	}
}

// InitAdminApp validates config, opens resources, and wires all 7 bounded contexts.
// If any provider fails or panics, all already-acquired resources (DB, listeners) are rolled back immediately.
func InitAdminApp(ctx context.Context, cfg AdminConfig) (app *AdminApp, err error) {
	owner := &provider.Lifetime{}
	defer func() {
		if app != nil {
			return
		}
		if closeErr := owner.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	return initAdminApp(ctx, cfg, owner)
}

// Run starts background loops (notifier, reconcile, directory sync, observability, optional metrics server),
// serves HTTP until ctx is cancelled, then waits for every background goroutine before returning.
// Callers must still defer app.Close() to release the database and any remaining resources after Run returns.
func (a *AdminApp) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	a.Notifier.Start(runCtx)
	if a.Syslog != nil && a.SyslogDispatcher != nil {
		_ = a.Syslog.Reload(runCtx)
		a.SyslogDispatcher.Start(runCtx)
		if a.Store != nil {
			a.Store.SetAuditHook(a.Syslog.EmitAudit)
		}
		if a.Alerts != nil {
			a.Alerts.SetSyslogHook(a.Syslog.EmitAlert)
		}
	}

	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		reconcileLoop(runCtx, a.Runtime.Reconcile)
	}()

	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		a.Directory.RunScheduledSync(runCtx)
	}()

	cloudSyncDone := make(chan struct{})
	go func() {
		defer close(cloudSyncDone)
		a.CloudDirectory.RunScheduledSync(runCtx)
	}()

	fqdnDone := make(chan struct{})
	go func() {
		defer close(fqdnDone)
		a.FQDNResolver.RunLoop(runCtx)
	}()

	if a.FlowLogs != nil && (a.Anomalies != nil || a.Syslog != nil) {
		a.FlowLogs.SetBatchHook(func(c context.Context, records []obsmodel.FlowLogRecord) {
			if a.Syslog != nil {
				a.Syslog.EmitFlows(records)
			}
			if a.Anomalies != nil {
				_ = a.Anomalies.EvaluateFlows(c)
			}
		})
	}
	flowDone := make(chan struct{})
	go func() {
		defer close(flowDone)
		a.FlowLogs.RunLoop(runCtx)
	}()

	dnsProxyDone := make(chan struct{})
	go func() {
		defer close(dnsProxyDone)
		a.DNSProxy.RunLoop(runCtx)
	}()

	anomalyDone := make(chan struct{})
	go func() {
		defer close(anomalyDone)
		a.Anomalies.RunLoopWith(runCtx, a.Telemetry)
	}()

	backupDone := make(chan struct{})
	go func() {
		defer close(backupDone)
		a.Backups.RunScheduledLoop(runCtx)
	}()

	obsDone := make(chan struct{})
	go func() {
		defer close(obsDone)
		a.HistoryMetrics.RunLoopWith(runCtx, a.Config.HistoryRetentionDays, a.Telemetry)
	}()

	hostMetricsDone := make(chan struct{})
	go func() {
		defer close(hostMetricsDone)
		if a.HostMetrics != nil {
			a.HostMetrics.RunLoop(runCtx)
		}
	}()

	metricsDone := make(chan struct{})
	if a.MetricsListener.Listener != nil {
		ln := a.MetricsListener.Listener
		go func() {
			defer close(metricsDone)
			lcfg := httpserver.ListenerConfig{
				ListenAddr:  a.Config.ListenAddr,
				CertPath:    a.Config.CertPath,
				KeyPath:     a.Config.KeyPath,
				MetricsAddr: a.Config.MetricsAddr,
			}
			if err := httpserver.ServeMetrics(runCtx, lcfg, ln, a.HistoryMetricsHandler.MetricsHandler(a.MetricsToken)); err != nil && runCtx.Err() == nil {
				_, _ = fmt.Fprintf(os.Stderr, "metrics server: %v\n", err)
			}
		}()
	} else {
		close(metricsDone)
	}

	if a.ManagedProxy != nil && a.ManagedProxyServer != nil {
		if proxyCfg, err := a.ManagedProxy.ReadConfig(runCtx); err == nil {
			if applyErr := a.ManagedProxyServer.ApplyConfig(runCtx, proxyCfg); applyErr != nil {
				log.Printf("managed proxy startup: %v", applyErr)
			}
		}
		a.ManagedProxy.SetReloadHook(func(hctx context.Context, cfg netmodel.ManagedProxyConfig) error {
			return a.ManagedProxyServer.ApplyConfig(runCtx, cfg)
		})
	}

	slaDone := make(chan struct{})
	go func() {
		defer close(slaDone)
		if a.SDWAN != nil {
			var pollFn func(context.Context) ([]netmodel.LinkQualitySample, error)
			if a.GatewayClient != nil {
				pollFn = a.GatewayClient.LinkQuality
			}
			var onSwitch func(context.Context)
			if a.Runtime != nil {
				onSwitch = func(sctx context.Context) {
					_ = a.Runtime.Reconcile(sctx)
				}
			}
			var purgeLogs func(context.Context, time.Time) error
			if a.Store != nil {
				purgeLogs = a.Store.PurgeEdgeAccessLogs
			}
			a.SDWAN.RunSLALoop(runCtx, pollFn, onSwitch, purgeLogs)
		}
	}()

	// Strict shutdown order: cancel ctx -> wait reconcile, directorySync, obsLoop, metricsServer, notifier.
	// Caller's defer app.Close() then closes the database after all workers have exited.
	defer func() {
		cancel()
		if a.ManagedProxyServer != nil {
			_ = a.ManagedProxyServer.Close()
		}
		<-reconcileDone
		<-syncDone
		<-cloudSyncDone
		<-fqdnDone
		<-flowDone
		<-dnsProxyDone
		<-anomalyDone
		<-backupDone
		<-obsDone
		<-hostMetricsDone
		<-slaDone
		<-metricsDone
		a.Notifier.Wait()
		if a.SyslogDispatcher != nil {
			a.SyslogDispatcher.Wait()
		}
	}()

	lcfg := httpserver.ListenerConfig{
		ListenAddr:  a.Config.ListenAddr,
		CertPath:    a.Config.CertPath,
		KeyPath:     a.Config.KeyPath,
		MetricsAddr: a.Config.MetricsAddr,
	}
	if a.EdgeMux != nil && a.EdgeTunnel != nil {
		a.EdgeMux.SetConnectorSyncHook(a.EdgeTunnel.SyncConnectorTargets)
	}
	var activeSNIMux *snimux.Mux
	if a.Config.EnableSNIMux && a.Config.CertPath != "" && a.EdgeMux != nil {
		sniCfg, _ := a.EdgeMux.ReadConfig(runCtx)
		sniRoutes, _ := a.EdgeMux.ListRoutes(runCtx)
		var connDialer snimux.ConnectorDialer
		if a.RevTunnelHub != nil {
			connDialer = func(dctx context.Context, connectorID, routeID, _ string) (net.Conn, error) {
				return a.RevTunnelHub.Dial(dctx, connectorID, routeID, netmodel.TunnelProtoTCP)
			}
		}
		activeSNIMux = snimux.New(snimux.Config{
			HandshakeTimeout: time.Duration(sniCfg.HandshakeTimeoutSec) * time.Second,
			MaxHelloBytes:    sniCfg.MaxHelloBytes,
		}, snimux.NewSafeDialer(snimux.DefaultDialTimeout, connDialer))
		applyLocal := func(cfg netmodel.SNIMuxConfig, routes []netmodel.TLSPassthroughRoute) {
			activeSNIMux.UpdateConfig(time.Duration(cfg.HandshakeTimeoutSec)*time.Second, cfg.MaxHelloBytes)
			activeSNIMux.SetEnabled(cfg.Enabled && cfg.DeployMode == netmodel.SNIDeployUnified)
			activeSNIMux.UpdateRoutes(snimux.CompileTargets(cfg, routes))
		}
		applyLocal(sniCfg, sniRoutes)
		a.EdgeMux.SetReloadHook(applyLocal)
	}
	return httpserver.ServeHTTPWithSNIMux(runCtx, lcfg, a.Handler, activeSNIMux)
}

// Close releases all owned resources (listeners, database) in reverse acquisition order.
func (a *AdminApp) Close() error {
	if a == nil || a.owner == nil {
		return nil
	}
	return a.owner.Close()
}

func reconcileLoop(ctx context.Context, reconcileOnce func(context.Context) error) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := reconcileOnce(reqCtx); err != nil && ctx.Err() == nil {
			log.Printf("reconcile gateway: %v", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
