package http

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	idsvc "github.com/goairix/openvpn/internal/domain/identity/service"
	"github.com/goairix/openvpn/internal/infrastructure/pkg/snimux"
)

const minMetricsTokenBytes = 16

// ListenerConfig defines address and optional TLS certificate/key paths for the admin HTTP server.
type ListenerConfig struct {
	ListenAddr  string
	CertPath    string
	KeyPath     string
	MetricsAddr string
}

// ValidateListener requires TLS for non-loopback network-facing admin listeners.
func ValidateListener(address, cert, key string) error {
	if cert != "" && key != "" {
		return nil
	}
	if cert != "" || key != "" {
		return fmt.Errorf("both TLS certificate and key are required")
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("TLS is required on a non-loopback listener")
	}
	return nil
}

// ValidateMetricsListener ensures -metrics-addr is a valid host:port and rejects
// unauthenticated exposure on non-loopback interfaces.
func ValidateMetricsListener(address, bearerToken string) error {
	if strings.TrimSpace(address) == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid metrics listen address %q: %w", address, err)
	}
	if bearerToken != "" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	return fmt.Errorf("metrics listener %q on a non-loopback address requires -metrics-token-file", address)
}

// LoadMetricsToken reads and validates the optional Prometheus bearer token file (>=16 bytes).
func LoadMetricsToken(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read metrics token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < minMetricsTokenBytes {
		return "", fmt.Errorf("metrics token must be at least %d bytes", minMetricsTokenBytes)
	}
	return token, nil
}

// LoadPassword reads the initial administrator secret from path and validates password complexity.
func LoadPassword(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	password := strings.TrimSpace(string(data))
	if err := idsvc.NewPasswordPolicyService().ValidateLocalPassword(password); err != nil {
		return "", fmt.Errorf("管理员初始化密码: %w", err)
	}
	return password, nil
}

// ServeHTTP serves the management API and SPA until ctx is cancelled, shutting down gracefully.
func ServeHTTP(ctx context.Context, cfg ListenerConfig, handler http.Handler) error {
	return ServeHTTPWithSNIMux(ctx, cfg, handler, nil)
}

// ServeHTTPWithSNIMux serves the management API and SPA, optionally placing a pure-Go
// TLS SNI multiplexer in front of the TLS listener so a single port 443 can host both
// the local HTTPS console/ZTNA and L4 TLS passthrough or tunnel endpoints.
func ServeHTTPWithSNIMux(ctx context.Context, cfg ListenerConfig, handler http.Handler, sniMux *snimux.Mux) error {
	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ErrorLog:          newFilteredHTTPErrorLog(log.Writer()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       time.Minute,
	}
	stop := context.AfterFunc(ctx, func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	})
	defer stop()

	var err error
	if cfg.CertPath != "" {
		reloader, loadErr := NewCertReloader(cfg.CertPath, cfg.KeyPath)
		if loadErr != nil {
			return loadErr
		}
		server.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		}
		if sniMux != nil {
			tcpLn, lnErr := net.Listen("tcp", cfg.ListenAddr)
			if lnErr != nil {
				return lnErr
			}
			muxCtx, cancelMux := context.WithCancel(ctx)
			defer cancelMux()
			muxErrCh := make(chan error, 1)
			go func() {
				muxErrCh <- sniMux.Serve(muxCtx, tcpLn)
			}()
			err = server.ServeTLS(sniMux.FallbackListener(), "", "")
			cancelMux()
			_ = tcpLn.Close()
			if muxErr := <-muxErrCh; muxErr != nil && ctx.Err() == nil && err == nil {
				err = muxErr
			}
		} else {
			err = server.ListenAndServeTLS("", "")
		}
	} else {
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeMetrics serves Prometheus metrics on ln until ctx is cancelled, enabling TLS on non-loopback
// listeners when server certs are configured.
func ServeMetrics(ctx context.Context, cfg ListenerConfig, ln net.Listener, handler http.Handler) error {
	server := &http.Server{
		Handler:           handler,
		ErrorLog:          newFilteredHTTPErrorLog(log.Writer()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
	stop := context.AfterFunc(ctx, func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	})
	defer stop()

	useTLS := false
	if cfg.CertPath != "" && cfg.KeyPath != "" {
		if host, _, err := net.SplitHostPort(cfg.MetricsAddr); err == nil {
			ip := net.ParseIP(host)
			if !(ip != nil && ip.IsLoopback()) && host != "localhost" {
				useTLS = true
			}
		}
	}
	var err error
	if useTLS {
		reloader, loadErr := NewCertReloader(cfg.CertPath, cfg.KeyPath)
		if loadErr != nil {
			_ = ln.Close()
			return loadErr
		}
		server.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		}
		err = server.ServeTLS(ln, "", "")
	} else {
		err = server.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
