// Package egressproxy implements pure-Go identity-aware HTTP CONNECT and SOCKS5
// zero-trust proxies with anti-SSRF, anti-DNS-rebinding, and RFC 1918 private escape guards.
package egressproxy

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// Credential holds the authenticated username and token presented via HTTP Proxy-Authorization or SOCKS5 RFC 1929.
type Credential struct {
	Username string
	Secret   string
}

// Decision is the zero-trust authorization verdict for one proxy connection attempt.
type Decision struct {
	Authenticated  bool
	Allowed        bool
	Actor          string
	Reason         string
	AllowPrivate   bool // True ONLY when matched by an explicit private Resource/Tunnel grant; false for public ExitNode only.
	ViaConnectorID string
	ViaServiceID   string
}

// Authorizer validates proxy credentials and checks whether the caller may reach host:port (resolvedIPs).
type Authorizer interface {
	Authorize(ctx context.Context, cred Credential, host string, port uint16, resolvedIPs []netip.Addr, sourceIP string) (Decision, error)
}

// PreAuthenticator is optionally implemented by Authorizer to verify credentials at SOCKS5 RFC 1929 subnegotiation.
type PreAuthenticator interface {
	Authenticate(ctx context.Context, cred Credential, sourceIP string) (actor string, ok bool, reason string, err error)
}

// ConnectorDialer dials an internal service behind an outbound EdgeConnector.
type ConnectorDialer func(ctx context.Context, connectorID, serviceID, protocol string) (net.Conn, error)

// AuditFunc persists an edge access audit log record for each proxy attempt.
type AuditFunc func(rec netmodel.EdgeAccessLog)

// Server manages dynamic HTTP CONNECT and SOCKS5 proxy listeners.
type Server struct {
	auth            Authorizer
	connectorDialer ConnectorDialer
	audit           AuditFunc
	dialTimeout     time.Duration

	mu           sync.Mutex
	cfg          netmodel.ManagedProxyConfig
	httpLn       net.Listener
	socksLn      net.Listener
	cancelHTTP   context.CancelFunc
	cancelSOCKS  context.CancelFunc
	activeByUser map[string]int
	activeConns  map[net.Conn]struct{}
}

// NewServer constructs a Managed Proxy Server.
func NewServer(auth Authorizer, connectorDialer ConnectorDialer, audit AuditFunc) *Server {
	return &Server{
		auth:            auth,
		connectorDialer: connectorDialer,
		audit:           audit,
		dialTimeout:     10 * time.Second,
		activeByUser:    make(map[string]int),
		activeConns:     make(map[net.Conn]struct{}),
	}
}

// HTTPAddr returns the live HTTP proxy address (empty when stopped).
func (s *Server) HTTPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

// SOCKS5Addr returns the live SOCKS5 proxy address (empty when stopped).
func (s *Server) SOCKS5Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.socksLn == nil {
		return ""
	}
	return s.socksLn.Addr().String()
}

// ApplyConfig reconciles the live HTTP CONNECT and SOCKS5 listeners to match cfg atomically.
func (s *Server) ApplyConfig(parentCtx context.Context, cfg netmodel.ManagedProxyConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if cfg.MaxConnsPerUser <= 0 {
		cfg.MaxConnsPerUser = netmodel.DefaultProxyMaxConns
	}
	if cfg.IdleTimeoutSec <= 0 {
		cfg.IdleTimeoutSec = netmodel.DefaultProxyIdleSec
	}

	needHTTPRebind := s.cfg.HTTPEnabled != cfg.HTTPEnabled || s.cfg.HTTPListenAddr != cfg.HTTPListenAddr
	needSOCKSRebind := s.cfg.SOCKS5Enabled != cfg.SOCKS5Enabled || s.cfg.SOCKS5ListenAddr != cfg.SOCKS5ListenAddr

	// Prepare new listeners first so bind failures never leave partial listener/config drift.
	var newHTTPLn, newSOCKSLn net.Listener
	var err error
	if needHTTPRebind && cfg.HTTPEnabled {
		if s.httpLn != nil && s.cfg.HTTPListenAddr == cfg.HTTPListenAddr {
			// Same address; keep existing listener.
			needHTTPRebind = false
		} else {
			newHTTPLn, err = net.Listen("tcp", cfg.HTTPListenAddr)
			if err != nil {
				return fmt.Errorf("egressproxy listen http %s: %w", cfg.HTTPListenAddr, err)
			}
		}
	}
	if needSOCKSRebind && cfg.SOCKS5Enabled {
		if s.socksLn != nil && s.cfg.SOCKS5ListenAddr == cfg.SOCKS5ListenAddr {
			needSOCKSRebind = false
		} else {
			newSOCKSLn, err = net.Listen("tcp", cfg.SOCKS5ListenAddr)
			if err != nil {
				if newHTTPLn != nil {
					_ = newHTTPLn.Close()
				}
				return fmt.Errorf("egressproxy listen socks5 %s: %w", cfg.SOCKS5ListenAddr, err)
			}
		}
	}

	if needHTTPRebind {
		if s.cancelHTTP != nil {
			s.cancelHTTP()
			s.cancelHTTP = nil
		}
		if s.httpLn != nil {
			_ = s.httpLn.Close()
			s.httpLn = nil
		}
		if newHTTPLn != nil {
			lctx, cancel := context.WithCancel(parentCtx)
			s.httpLn = newHTTPLn
			s.cancelHTTP = cancel
			go s.serveHTTPProxy(lctx, newHTTPLn)
		}
	}

	if needSOCKSRebind {
		if s.cancelSOCKS != nil {
			s.cancelSOCKS()
			s.cancelSOCKS = nil
		}
		if s.socksLn != nil {
			_ = s.socksLn.Close()
			s.socksLn = nil
		}
		if newSOCKSLn != nil {
			lctx, cancel := context.WithCancel(parentCtx)
			s.socksLn = newSOCKSLn
			s.cancelSOCKS = cancel
			go s.serveSOCKS5(lctx, newSOCKSLn)
		}
	}

	s.cfg = cfg
	return nil
}

func (s *Server) trackConn(c net.Conn) {
	s.mu.Lock()
	s.activeConns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) untrackConn(c net.Conn) {
	s.mu.Lock()
	delete(s.activeConns, c)
	s.mu.Unlock()
}

// Close shuts down both proxy listeners and terminates active proxied connections cleanly.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.cancelHTTP != nil {
		s.cancelHTTP()
		s.cancelHTTP = nil
	}
	if s.cancelSOCKS != nil {
		s.cancelSOCKS()
		s.cancelSOCKS = nil
	}
	var err error
	if s.httpLn != nil {
		err = errors.Join(err, s.httpLn.Close())
		s.httpLn = nil
	}
	if s.socksLn != nil {
		err = errors.Join(err, s.socksLn.Close())
		s.socksLn = nil
	}
	conns := make([]net.Conn, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.activeConns = make(map[net.Conn]struct{})
	s.mu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
	return err
}

func (s *Server) currentLimits() (maxConns int, idleTimeout time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	maxConns = s.cfg.MaxConnsPerUser
	if maxConns <= 0 {
		maxConns = netmodel.DefaultProxyMaxConns
	}
	sec := s.cfg.IdleTimeoutSec
	if sec <= 0 {
		sec = netmodel.DefaultProxyIdleSec
	}
	return maxConns, time.Duration(sec) * time.Second
}

func (s *Server) acquireUserSlot(actor string) bool {
	maxConns, _ := s.currentLimits()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeByUser[actor] >= maxConns {
		return false
	}
	s.activeByUser[actor]++
	return true
}

func (s *Server) releaseUserSlot(actor string) {
	s.mu.Lock()
	if s.activeByUser[actor] > 0 {
		s.activeByUser[actor]--
		if s.activeByUser[actor] == 0 {
			delete(s.activeByUser, actor)
		}
	}
	s.mu.Unlock()
}

func (s *Server) recordAudit(kind, actor, sourceIP, proto, target, action, reason string, inBytes, outBytes int64) {
	if s.audit == nil {
		return
	}
	s.audit(netmodel.EdgeAccessLog{
		GatewayID: "default",
		CreatedAt: time.Now().UTC(),
		Kind:      kind,
		Actor:     actor,
		SourceIP:  sourceIP,
		Protocol:  proto,
		Target:    target,
		Action:    action,
		Reason:    reason,
		BytesIn:   inBytes,
		BytesOut:  outBytes,
	})
}

// resolveAndAuthorize authenticates FIRST (preventing unauthenticated DNS/SSRF oracles and allowing
// connector-private targets), then resolves host ONCE (preventing DNS rebinding), enforces cloud metadata/SSRF
// checks, runs full IP-based resource authorization, and enforces the RFC 1918 / CGNAT / ULA private escape guard.
func (s *Server) resolveAndAuthorize(
	ctx context.Context,
	cred Credential,
	host string,
	port uint16,
	sourceIP string,
) (Decision, []netip.Addr, error) {
	if s.auth == nil {
		return Decision{Authenticated: false, Allowed: false, Reason: "代理鉴权引擎未就绪"}, nil, nil
	}
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || port == 0 {
		// Still authenticate first to avoid leaking target validation state to unauthenticated callers.
		if pa, ok := s.auth.(PreAuthenticator); ok {
			actor, authed, reason, err := pa.Authenticate(ctx, cred, sourceIP)
			if err != nil {
				return Decision{}, nil, err
			}
			if !authed {
				return Decision{Authenticated: false, Allowed: false, Actor: actor, Reason: reason}, nil, nil
			}
		}
		return Decision{Authenticated: true, Allowed: false, Reason: "无效的目标主机或端口"}, nil, nil
	}

	// Phase 1: Authenticate & check connector-tunnel match BEFORE performing any host DNS lookup.
	dec, err := s.auth.Authorize(ctx, cred, host, port, nil, sourceIP)
	if err != nil {
		return Decision{}, nil, err
	}
	if !dec.Authenticated {
		return dec, nil, nil
	}
	// If matched to an authorized zero-trust connector tunnel, the connector performs local resolution/SSRF checks.
	if dec.Allowed && dec.ViaConnectorID != "" {
		return dec, nil, nil
	}

	// Phase 2: Single-shot DNS resolution (authenticated callers only).
	var resolved []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		resolved = []netip.Addr{ip.Unmap()}
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, err := net.DefaultResolver.LookupNetIP(lookupCtx, "ip", host)
		cancel()
		if err != nil || len(ips) == 0 {
			return Decision{Authenticated: true, Allowed: false, Actor: dec.Actor, Reason: "目标域名解析失败"}, nil, nil
		}
		for _, raw := range ips {
			resolved = append(resolved, raw.Unmap())
		}
	}

	// Hard SSRF block: cloud metadata / link-local / multicast / unspecified / loopback are NEVER dialable directly.
	for _, ip := range resolved {
		if !netmodel.IsSafeEdgeTargetIP(ip, false) {
			return Decision{
				Authenticated: true,
				Allowed:       false,
				Actor:         dec.Actor,
				Reason:        "安全拦截：禁止通过代理访问环回、链路本地或云元数据地址",
			}, resolved, nil
		}
	}

	// Phase 3: Re-evaluate with resolved IPs so IP-based private resource grants can match.
	if !dec.Allowed || !dec.AllowPrivate {
		ipDec, err := s.auth.Authorize(ctx, cred, host, port, resolved, sourceIP)
		if err != nil {
			return Decision{}, resolved, err
		}
		dec = ipDec
	}
	if !dec.Authenticated || !dec.Allowed {
		return dec, resolved, nil
	}

	// Critical zero-trust private escape guard:
	// If access was only granted via public ExitNode (AllowPrivate=false), reject EVERY private/reserved IP!
	if !dec.AllowPrivate && dec.ViaConnectorID == "" {
		for _, ip := range resolved {
			if IsPrivateOrReservedIP(ip) {
				dec.Allowed = false
				dec.Reason = "策略拒绝：未命中已授权内网资源，禁止经公网出口逃逸至私网地址"
				return dec, resolved, nil
			}
		}
	}
	return dec, resolved, nil
}

func (s *Server) dialTarget(ctx context.Context, dec Decision, resolved []netip.Addr, port uint16) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, s.dialTimeout)
	defer cancel()

	if dec.ViaConnectorID != "" && dec.ViaServiceID != "" {
		if s.connectorDialer == nil {
			return nil, errors.New("connector dialer unavailable")
		}
		return s.connectorDialer(dialCtx, dec.ViaConnectorID, dec.ViaServiceID, netmodel.TunnelProtoTCP)
	}

	d := &net.Dialer{Timeout: s.dialTimeout}
	portStr := strconv.Itoa(int(port))
	var lastErr error
	for _, ip := range resolved {
		c, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(ip.String(), portStr))
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("no dialable resolved IP")
}

// IsPrivateOrReservedIP returns true for RFC 1918, CGNAT (100.64/10), 0.0.0.0/8, 240.0.0.0/4,
// loopback, link-local, IPv6 ULA (fc00::/7), NAT64 (64:ff9b::/96), multicast, unspecified, broadcast, and cloud IMDS.
func IsPrivateOrReservedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if !netmodel.IsSafeEdgeTargetIP(ip, false) {
		return true
	}
	if ip.Is4() && cgnatPrefix.Contains(ip) {
		return true
	}
	return false
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func remoteIPString(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return addr.String()
	}
	return host
}

func bridgeCounting(client, upstream net.Conn, idleTimeout time.Duration) (bytesIn, bytesOut int64) {
	var inCnt, outCnt atomic.Int64
	var wg sync.WaitGroup
	wg.Add(2)

	pipe := func(dst, src net.Conn, counter *atomic.Int64) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			if idleTimeout > 0 {
				_ = src.SetReadDeadline(time.Now().Add(idleTimeout))
			}
			n, rerr := src.Read(buf)
			if n > 0 {
				counter.Add(int64(n))
				if idleTimeout > 0 {
					_ = dst.SetWriteDeadline(time.Now().Add(idleTimeout))
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if rerr != nil {
				break
			}
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go pipe(upstream, client, &inCnt)
	go pipe(client, upstream, &outCnt)
	wg.Wait()
	return inCnt.Load(), outCnt.Load()
}

func logAcceptErr(kind string, ctx context.Context, err error) {
	if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("egressproxy %s accept: %v", kind, err)
	}
}
