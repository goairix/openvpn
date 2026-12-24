package provider

import (
	"errors"
	"fmt"
	"net"
	"net/http"

	httpserver "github.com/goairix/openvpn/internal/infrastructure/server/http"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
	"github.com/goairix/openvpn/internal/interfaces/http/router"
)

// ProvideListenerValidation validates the admin HTTP listener TLS constraints upfront.
func ProvideListenerValidation(cfg AdminConfig) (SecureCookieFlag, error) {
	if err := httpserver.ValidateListener(cfg.ListenAddr, cfg.CertPath, cfg.KeyPath); err != nil {
		return false, err
	}
	return SecureCookieFlag(cfg.CertPath != ""), nil
}

// ProvideTrustedProxies parses configured reverse-proxy CIDRs/IPs.
func ProvideTrustedProxies(cfg AdminConfig) (TrustedProxies, error) {
	prefixes, err := middleware.ParseTrustedProxies(cfg.TrustedProxiesRaw)
	if err != nil {
		return nil, err
	}
	return TrustedProxies(prefixes), nil
}

// ProvideInitialAdminPassword loads and validates the bootstrap administrator password.
func ProvideInitialAdminPassword(cfg AdminConfig) (InitialAdminPassword, error) {
	if cfg.PasswordOverride != "" {
		return InitialAdminPassword(cfg.PasswordOverride), nil
	}
	pw, err := httpserver.LoadPassword(cfg.PasswordFile)
	if err != nil {
		return "", err
	}
	return InitialAdminPassword(pw), nil
}

// ProvideMetricsToken loads and validates the optional /metrics bearer token file.
func ProvideMetricsToken(cfg AdminConfig) (MetricsToken, error) {
	token, err := httpserver.LoadMetricsToken(cfg.MetricsTokenFile)
	if err != nil {
		return "", err
	}
	if err := httpserver.ValidateMetricsListener(cfg.MetricsAddr, token); err != nil {
		return "", err
	}
	return MetricsToken(token), nil
}

// ProvideMetricsListener binds the optional Prometheus metrics listener synchronously and registers cleanup on owner.
func ProvideMetricsListener(cfg AdminConfig, _ MetricsToken, owner *Lifetime) (MetricsListener, error) {
	if cfg.MetricsAddr == "" {
		return MetricsListener{}, nil
	}
	ln, err := net.Listen("tcp", cfg.MetricsAddr)
	if err != nil {
		return MetricsListener{}, fmt.Errorf("listen metrics %s: %w", cfg.MetricsAddr, err)
	}
	owner.Own(func() error {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			return err
		}
		return nil
	})
	return MetricsListener{Listener: ln}, nil
}

// ProvideHTTPHandler builds the consolidated HTTP API + SPA router.
func ProvideHTTPHandler(deps router.Deps) http.Handler {
	return router.New(deps)
}
