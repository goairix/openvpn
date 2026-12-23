package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/goairix/openvpn/internal/admin"
	"github.com/goairix/openvpn/internal/application"
	"github.com/goairix/openvpn/internal/auth"
	"github.com/goairix/openvpn/internal/credential"
	"github.com/goairix/openvpn/internal/gateway"
	"github.com/goairix/openvpn/internal/notify"
	"github.com/goairix/openvpn/internal/publish"
	gatewayruntime "github.com/goairix/openvpn/internal/runtime/gateway"
	"github.com/goairix/openvpn/internal/runtime/vpn"
	"github.com/goairix/openvpn/internal/runtime/wireguard"
	"github.com/goairix/openvpn/internal/secretbox"
	"github.com/goairix/openvpn/internal/store"
)

func run(cfg config) error {
	if cfg.printDesiredVersion {
		return printDesiredVersion(cfg)
	}
	if err := admin.ValidateListener(cfg.listen, cfg.cert, cfg.key); err != nil {
		return err
	}
	trustedProxies, err := admin.ParseTrustedProxies(cfg.trustedProxies)
	if err != nil {
		return err
	}
	var box *secretbox.Box
	if cfg.encryptionKeyFile != "" {
		box, err = secretbox.LoadFile(cfg.encryptionKeyFile)
		if err != nil {
			return err
		}
	}
	metricsToken, err := admin.LoadMetricsToken(cfg.metricsTokenFile)
	if err != nil {
		return err
	}
	if err := admin.ValidateMetricsListener(cfg.metricsAddr, metricsToken); err != nil {
		return err
	}
	password, err := admin.LoadPassword(cfg.passwordFile)
	if err != nil {
		return err
	}

	// Bind optional metrics listener synchronously before starting any background goroutines
	// so bind failures exit cleanly without deadlocking shutdown waits.
	var metricsLn net.Listener
	if cfg.metricsAddr != "" {
		metricsLn, err = net.Listen("tcp", cfg.metricsAddr)
		if err != nil {
			return fmt.Errorf("listen metrics %s: %w", cfg.metricsAddr, err)
		}
	}
	metricsOwned := false
	defer func() {
		if metricsLn != nil && !metricsOwned {
			_ = metricsLn.Close()
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()

	management := application.New(db)
	if err := management.MigrateSites(ctx); err != nil {
		return err
	}
	if err := management.BootstrapAdmin(ctx, "admin", password); err != nil {
		return err
	}
	source, err := loadLDAP()
	if err != nil {
		return err
	}

	gw := gateway.NewClient(cfg.socket)
	publisher := publish.New(management, gw)
	vpnClient := vpn.Client{Gateway: gw}
	wgClient := wireguard.Client{Socket: gw}
	devices := &credential.Service{
		DB:        management,
		VPN:       vpnClient,
		WireGuard: wgClient,
		Publish: func(ctx context.Context) error {
			result := publisher.PublishLatest(ctx)
			if result.State != "applied" {
				return fmt.Errorf("gateway state %s: %v", result.State, result.Err)
			}
			return nil
		},
	}
	notifier := notify.NewDispatcher(auth.NetGuardOptions{AllowPrivate: true})
	notifier.Start(ctx)

	handler := admin.New(admin.Options{
		DB:               management,
		Publisher:        publisher,
		Devices:          devices,
		Directory:        source,
		Notifier:         notifier,
		PublishConfig:    vpnClient.PublishConfig,
		ReadConfig:       vpnClient.ReadConfig,
		DeviceCertExpiry: vpnClient.DeviceCertExpiry,
		Sessions:         vpnClient.Sessions,
		WireGuardPeers:   wgClient.Peers,
		Disconnect:       vpnClient.Disconnect,
		ConfigBarrier:    gw.ConfigBarrier,
		ConfigReady:      vpnClient.Ready,
		Diagnostics: func(ctx context.Context) (gatewayruntime.Diagnostics, error) {
			return gatewayruntime.ReadDiagnostics(ctx, gw)
		},
		StaticDir:      cfg.static,
		SecureCookie:   cfg.cert != "",
		TrustedProxies: trustedProxies,
		SecretBox:      box,
	})
	devices.Publish = func(ctx context.Context) error {
		result := handler.PublishGateway(ctx)
		if result.State != "applied" {
			return fmt.Errorf("gateway state %s: %v", result.State, result.Err)
		}
		return nil
	}

	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		reconcile(ctx, handler.Reconcile)
	}()
	syncDone := make(chan struct{})
	go func() {
		defer close(syncDone)
		handler.RunScheduledDirectorySync(ctx)
	}()
	obsDone := make(chan struct{})
	go func() {
		defer close(obsDone)
		handler.RunObservabilityLoop(ctx, cfg.historyRetentionDays)
	}()
	metricsDone := make(chan struct{})
	if metricsLn != nil {
		metricsOwned = true
		go func() {
			defer close(metricsDone)
			if err := serveMetrics(ctx, cfg, metricsLn, handler.MetricsHandler(metricsToken)); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "metrics server: %v\n", err)
			}
		}()
	} else {
		close(metricsDone)
	}
	// Cancel ctx first, then wait for all background loops, metrics server, and notifier before closing DB.
	defer func() {
		stop()
		<-reconcileDone
		<-syncDone
		<-obsDone
		<-metricsDone
		notifier.Wait()
	}()
	return serveHTTP(ctx, cfg, handler)
}

func printDesiredVersion(cfg config) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	version, err := readDesiredVersion(ctx, cfg)
	if err != nil {
		return err
	}
	_, err = fmt.Println(version)
	return err
}

func readDesiredVersion(ctx context.Context, cfg config) (uint64, error) {
	switch cfg.driver {
	case "sqlite":
		return store.DesiredPolicyVersion(ctx, cfg.database)
	case "postgres":
		dsn, err := os.ReadFile(cfg.dsnFile)
		if err != nil {
			return 0, fmt.Errorf("read PostgreSQL DSN file: %w", err)
		}
		return store.DesiredPolicyVersionPostgres(ctx, strings.TrimSpace(string(dsn)))
	default:
		return 0, fmt.Errorf("unsupported repository backend %q", cfg.driver)
	}
}

func openStore(ctx context.Context, cfg config) (*store.Store, error) {
	switch cfg.driver {
	case "sqlite":
		return store.Open(ctx, cfg.database)
	case "postgres":
		dsn, err := os.ReadFile(cfg.dsnFile)
		if err != nil {
			return nil, fmt.Errorf("read PostgreSQL DSN file: %w", err)
		}
		return store.OpenPostgres(ctx, strings.TrimSpace(string(dsn)))
	default:
		return nil, fmt.Errorf("unsupported repository backend %q", cfg.driver)
	}
}
