package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/goairix/openvpn/internal/di"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

func run(cfg config) error {
	if cfg.printDesiredVersion {
		return printDesiredVersion(cfg)
	}
	defaultLDAP, err := loadLDAP()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app, err := di.InitAdminApp(ctx, di.AdminConfig{
		ListenAddr:           cfg.listen,
		DatabasePath:         cfg.database,
		Driver:               cfg.driver,
		DSNFile:              cfg.dsnFile,
		GatewaySocket:        cfg.socket,
		StaticDir:            cfg.static,
		PasswordFile:         cfg.passwordFile,
		CertPath:             cfg.cert,
		KeyPath:              cfg.key,
		TrustedProxiesRaw:    cfg.trustedProxies,
		EncryptionKeyFile:    cfg.encryptionKeyFile,
		MetricsAddr:          cfg.metricsAddr,
		MetricsTokenFile:     cfg.metricsTokenFile,
		HistoryRetentionDays: cfg.historyRetentionDays,
		EnableSNIMux:         cfg.enableSNIMux,
		ClientReleasesDir:    cfg.clientReleasesDir,
		DefaultLDAP:          defaultLDAP,
	})
	if err != nil {
		return err
	}
	defer func() {
		_ = app.Close()
	}()
	return app.Run(ctx)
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
