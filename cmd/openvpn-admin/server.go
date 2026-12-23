package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/admin"
)

func reconcile(ctx context.Context, reconcileOnce func(context.Context) error) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		request, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := reconcileOnce(request); err != nil && ctx.Err() == nil {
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

func serveHTTP(ctx context.Context, cfg config, handler http.Handler) error {
	server := &http.Server{
		Addr:              cfg.listen,
		Handler:           handler,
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
	if cfg.cert != "" {
		reloader, loadErr := admin.NewCertReloader(cfg.cert, cfg.key)
		if loadErr != nil {
			return loadErr
		}
		server.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: reloader.GetCertificate,
		}
		err = server.ListenAndServeTLS("", "")
	} else {
		err = server.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func serveMetrics(ctx context.Context, cfg config, ln net.Listener, handler http.Handler) error {
	server := &http.Server{
		Handler:           handler,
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
	// Protect bearer tokens on non-loopback metrics listeners with TLS when server certs are available.
	useTLS := false
	if cfg.cert != "" && cfg.key != "" {
		if host, _, err := net.SplitHostPort(cfg.metricsAddr); err == nil {
			ip := net.ParseIP(host)
			if !(ip != nil && ip.IsLoopback()) && host != "localhost" {
				useTLS = true
			}
		}
	}
	var err error
	if useTLS {
		reloader, loadErr := admin.NewCertReloader(cfg.cert, cfg.key)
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
