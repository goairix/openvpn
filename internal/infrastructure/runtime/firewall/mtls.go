package firewall

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/infrastructure/pkg/mtls"
)

// MTLSConfig configures an optional TLS 1.3 mutual-TLS HTTPS listener on openvpn-gateway
// so a remote openvpn-admin control plane can manage this gateway over the network.
type MTLSConfig struct {
	ListenAddr      string
	CAFile          string
	CertFile        string
	KeyFile         string
	AllowedClientCN string
}

// Enabled reports whether mTLS network listening is configured.
func (c MTLSConfig) Enabled() bool {
	return strings.TrimSpace(c.ListenAddr) != ""
}

// ServeMTLS serves the gateway HTTP mux over TLS 1.3 mutual authentication until ctx is cancelled.
func ServeMTLS(ctx context.Context, cfg MTLSConfig, handler http.Handler) error {
	if !cfg.Enabled() {
		return nil
	}
	caPEM, err := os.ReadFile(cfg.CAFile)
	if err != nil {
		return fmt.Errorf("read gateway mTLS CA file: %w", err)
	}
	certPEM, err := os.ReadFile(cfg.CertFile)
	if err != nil {
		return fmt.Errorf("read gateway mTLS cert file: %w", err)
	}
	keyPEM, err := os.ReadFile(cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("read gateway mTLS key file: %w", err)
	}
	tlsCfg, err := mtls.ServerTLSConfig(caPEM, certPEM, keyPEM, cfg.AllowedClientCN)
	if err != nil {
		return err
	}
	ln, err := tls.Listen("tcp", cfg.ListenAddr, tlsCfg)
	if err != nil {
		return fmt.Errorf("listen gateway mTLS on %s: %w", cfg.ListenAddr, err)
	}
	defer ln.Close()
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	stop := context.AfterFunc(ctx, func() { _ = server.Close() })
	defer stop()
	if err := server.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// NewMTLSClient constructs a gateway Client targeting a remote mTLS HTTPS endpoint (no redirects).
func NewMTLSClient(endpoint string, tlsCfg *tls.Config) (*Client, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("invalid remote gateway mTLS endpoint %q (must be https://host:port)", endpoint)
	}
	if tlsCfg == nil {
		return nil, errors.New("TLS configuration is required for mTLS gateway client")
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/")
	dialer := &net.Dialer{Timeout: 4 * time.Second, KeepAlive: 30 * time.Second}
	return &Client{
		baseURL: base,
		http: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext:           dialer.DialContext,
				TLSClientConfig:       tlsCfg,
				ForceAttemptHTTP2:     true,
				MaxIdleConns:          16,
				IdleConnTimeout:       60 * time.Second,
				TLSHandshakeTimeout:   4 * time.Second,
				ExpectContinueTimeout: 1 * time.Second,
			},
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}
