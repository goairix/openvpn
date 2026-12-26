package revtunnel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// AgentConfig configures an outbound edge connector daemon.
type AgentConfig struct {
	WSURL            string
	Token            string
	Version          string
	InsecureSkipTLS  bool
	InitialBackoff   time.Duration
	MaxBackoff       time.Duration
	PingInterval     time.Duration
	HeartbeatTimeout time.Duration
	DialTimeout      time.Duration
}

// Agent maintains an outbound HTTPS/WSS tunnel to the control plane and only dials
// local targets explicitly synced in its control-plane allowlist.
type Agent struct {
	cfg AgentConfig

	mu        sync.RWMutex
	allowlist map[string]TargetSpec
}

// NewAgent constructs an Agent.
func NewAgent(cfg AgentConfig) *Agent {
	if cfg.InitialBackoff <= 0 {
		cfg.InitialBackoff = time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 30 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 10 * time.Second
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	return &Agent{
		cfg:       cfg,
		allowlist: make(map[string]TargetSpec),
	}
}

// Run connects and reconnects with exponential backoff until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	backoff := a.cfg.InitialBackoff
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		connectedAt := time.Now()
		err := a.runOnce(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if time.Since(connectedAt) > 15*time.Second {
			backoff = a.cfg.InitialBackoff
		}
		if err != nil {
			log.Printf("revtunnel connector disconnected: %v (reconnecting in %s)", err, backoff)
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		backoff *= 2
		if backoff > a.cfg.MaxBackoff {
			backoff = a.cfg.MaxBackoff
		}
	}
}

func (a *Agent) runOnce(ctx context.Context) error {
	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+strings.TrimSpace(a.cfg.Token))
	headers.Set("X-Connector-Version", a.cfg.Version)

	var tlsCfg *tls.Config
	if a.cfg.InsecureSkipTLS {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	}
	conn, br, err := DialWebSocket(ctx, a.cfg.WSURL, headers, tlsCfg)
	if err != nil {
		return err
	}

	sess := NewMuxSession(conn, br, MuxOptions{
		IsClient:         true,
		MaxStreams:       DefaultMaxStreams,
		PingInterval:     a.cfg.PingInterval,
		HeartbeatTimeout: a.cfg.HeartbeatTimeout,
		OnConfigSync:     a.updateAllowlist,
		OnIncomingStream: a.handleStream,
	})
	defer func() { _ = sess.Close() }()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return nil
	case <-sess.Done():
		return errors.New("tunnel session closed")
	}
}

func (a *Agent) updateAllowlist(specs []TargetSpec) {
	next := make(map[string]TargetSpec, len(specs))
	for _, sp := range specs {
		if sp.ServiceID == "" {
			continue
		}
		// Enforce safety locally on the agent even if a malformed target is ever synced.
		if err := netmodel.ValidateSafeHostPort(sp.TargetAddr, true); err != nil {
			continue
		}
		next[sp.ServiceID] = sp
	}
	a.mu.Lock()
	a.allowlist = next
	a.mu.Unlock()
}

func (a *Agent) handleStream(stream *Stream, serviceID, protocol string) error {
	a.mu.RLock()
	spec, allowed := a.allowlist[serviceID]
	a.mu.RUnlock()
	if !allowed {
		return fmt.Errorf("service %q not in local connector allowlist", serviceID)
	}
	if err := netmodel.ValidateSafeHostPort(spec.TargetAddr, true); err != nil {
		return fmt.Errorf("target blocked by local safety policy: %w", err)
	}

	proto := strings.ToLower(strings.TrimSpace(protocol))
	if proto == "" {
		proto = strings.ToLower(strings.TrimSpace(spec.Protocol))
	}
	if proto == "udp" {
		return a.serveUDPStream(stream, spec.TargetAddr)
	}
	return a.serveTCPStream(stream, spec.TargetAddr)
}

func (a *Agent) dialSafe(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: a.cfg.DialTimeout}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !netmodel.IsSafeEdgeTargetIP(ip, true) {
			return nil, fmt.Errorf("blocked unsafe IP %s", ip)
		}
		return d.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), portStr))
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	var lastErr error
	for _, raw := range ips {
		ip := raw.Unmap()
		if !netmodel.IsSafeEdgeTargetIP(ip, true) {
			return nil, fmt.Errorf("blocked unsafe resolved IP %s", ip)
		}
		c, dialErr := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), portStr))
		if dialErr == nil {
			return c, nil
		}
		lastErr = dialErr
	}
	return nil, lastErr
}

func (a *Agent) serveTCPStream(stream *Stream, targetAddr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.DialTimeout)
	targetConn, err := a.dialSafe(ctx, "tcp", targetAddr)
	cancel()
	if err != nil {
		return err
	}
	stream.Accept()
	defer targetConn.Close()
	defer stream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetConn, stream)
		if cw, ok := targetConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(stream, targetConn)
		_ = stream.CloseWrite()
	}()
	wg.Wait()
	return nil
}

func (a *Agent) serveUDPStream(stream *Stream, targetAddr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), a.cfg.DialTimeout)
	targetConn, err := a.dialSafe(ctx, "udp", targetAddr)
	cancel()
	if err != nil {
		return err
	}
	stream.Accept()
	defer targetConn.Close()
	defer stream.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, MaxUDPDatagramBytes)
		for {
			_ = targetConn.SetReadDeadline(time.Now().Add(2 * time.Minute))
			n, err := targetConn.Read(buf)
			if err != nil {
				return
			}
			if n > 0 {
				if _, werr := stream.Write(buf[:n]); werr != nil {
					return
				}
			}
		}
	}()

	buf := make([]byte, MaxUDPDatagramBytes)
	for {
		n, err := stream.Read(buf)
		if err != nil {
			break
		}
		if n > 0 {
			if _, werr := targetConn.Write(buf[:n]); werr != nil {
				break
			}
		}
	}
	_ = targetConn.Close()
	<-done
	return nil
}
