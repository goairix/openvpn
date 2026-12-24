package di

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInitAdminAppRollsBackResourcesOnMetricsBindFailure(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("occupy local port: %v", err)
	}
	defer occupied.Close()

	dbPath := filepath.Join(t.TempDir(), "rollback.db")
	cfg := AdminConfig{
		ListenAddr:           "127.0.0.1:0",
		DatabasePath:         dbPath,
		Driver:               "sqlite",
		GatewaySocket:        filepath.Join(t.TempDir(), "missing.sock"),
		PasswordOverride:     "admin-password-1",
		MetricsAddr:          occupied.Addr().String(),
		HistoryRetentionDays: 30,
	}

	app, err := InitAdminApp(context.Background(), cfg)
	if err == nil {
		_ = app.Close()
		t.Fatalf("expected InitAdminApp to fail when metrics port is already occupied")
	}
	if app != nil {
		t.Fatalf("expected nil app on startup error")
	}
	if _, statErr := os.Stat(dbPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected fail-fast metrics bind before creating SQLite file, statErr=%v", statErr)
	}
}

func TestInitAdminAppReleasesMetricsListenerOnStoreFailure(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe free port: %v", err)
	}
	metricsAddr := probe.Addr().String()
	_ = probe.Close()

	cfg := AdminConfig{
		ListenAddr:           "127.0.0.1:0",
		Driver:               "unsupported-driver",
		GatewaySocket:        filepath.Join(t.TempDir(), "missing.sock"),
		PasswordOverride:     "admin-password-1",
		MetricsAddr:          metricsAddr,
		HistoryRetentionDays: 30,
	}

	app, err := InitAdminApp(context.Background(), cfg)
	if err == nil {
		_ = app.Close()
		t.Fatalf("expected InitAdminApp to fail for unsupported DB driver")
	}
	// The bound metrics port must have been rolled back immediately.
	rebound, rebindErr := net.Listen("tcp", metricsAddr)
	if rebindErr != nil {
		t.Fatalf("expected metrics port %s to be released on startup rollback: %v", metricsAddr, rebindErr)
	}
	_ = rebound.Close()
}

func TestAdminAppGracefulShutdownOrder(t *testing.T) {
	metricsProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe free port: %v", err)
	}
	metricsAddr := metricsProbe.Addr().String()
	_ = metricsProbe.Close()

	cfg := AdminConfig{
		ListenAddr:           "127.0.0.1:0",
		DatabasePath:         filepath.Join(t.TempDir(), "graceful.db"),
		Driver:               "sqlite",
		GatewaySocket:        filepath.Join(t.TempDir(), "missing.sock"),
		PasswordOverride:     "admin-password-1",
		MetricsAddr:          metricsAddr,
		HistoryRetentionDays: 30,
	}

	app, err := InitAdminApp(context.Background(), cfg)
	if err != nil {
		t.Fatalf("InitAdminApp: %v", err)
	}
	defer func() {
		if closeErr := app.Close(); closeErr != nil {
			t.Errorf("app.Close: %v", closeErr)
		}
	}()

	// Verify HTTP handler responds cleanly to /api/auth/providers.
	rec := httptest.NewRecorder()
	app.Handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/auth/providers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/auth/providers, got %d", rec.Code)
	}

	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- app.Run(runCtx)
	}()

	// Give background goroutines and HTTP server a moment to start, then cancel.
	time.Sleep(150 * time.Millisecond)
	cancel()

	select {
	case runErr := <-done:
		if runErr != nil {
			t.Fatalf("app.Run returned unexpected error on graceful shutdown: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("app.Run did not shut down within 5s")
	}
}
