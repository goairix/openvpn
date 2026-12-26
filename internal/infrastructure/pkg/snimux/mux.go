package snimux

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Config tunes SNI multiplexer safety limits.
type Config struct {
	HandshakeTimeout time.Duration
	MaxHelloBytes    int
	DialTimeout      time.Duration
	MaxHandshakes    int
}

const defaultMaxHandshakes = 512

// RouteTarget describes one compiled L4 SNI passthrough or protocol routing rule.
type RouteTarget struct {
	ID             string
	Name           string
	SNIHost        string
	TargetKind     string // "direct", "connector", "local_wstunnel", "local_openvpn"
	TargetAddr     string
	ConnectorID    string
	AllowedCIDRs   []netip.Prefix
	DenyAll        bool // true when non-empty AllowedCIDRs failed parsing (fail-closed)
	MaxConnections int
	Enabled        bool
}

// DialerFunc establishes an upstream connection for a matched SNI route.
type DialerFunc func(ctx context.Context, target RouteTarget) (net.Conn, error)

type routeEntry struct {
	target RouteTarget
	active *atomic.Int64
}

// Mux inspects incoming TLS ClientHello SNI headers on a single TCP listener and dispatches
// connections either to matched L4 passthrough backends or to the local fallback listener.
type Mux struct {
	cfg          Config
	dialer       DialerFunc
	fallback     *chanListener
	handshakeSem chan struct{}

	mu          sync.RWMutex
	enabled     bool
	routes      map[string]*routeEntry
	activeConns map[net.Conn]struct{}
}

// New constructs a Mux ready to serve connections. When dialer is nil, a standard TCP dialer is used.
func New(cfg Config, dialer DialerFunc) *Mux {
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if cfg.MaxHelloBytes <= 0 {
		cfg.MaxHelloBytes = DefaultMaxHelloBytes
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = DefaultDialTimeout
	}
	if cfg.MaxHandshakes <= 0 {
		cfg.MaxHandshakes = defaultMaxHandshakes
	}
	if dialer == nil {
		d := &net.Dialer{Timeout: cfg.DialTimeout}
		dialer = func(ctx context.Context, target RouteTarget) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", target.TargetAddr)
		}
	}
	return &Mux{
		cfg:          cfg,
		dialer:       dialer,
		fallback:     newChanListener(),
		handshakeSem: make(chan struct{}, cfg.MaxHandshakes),
		enabled:      true,
		routes:       make(map[string]*routeEntry),
		activeConns:  make(map[net.Conn]struct{}),
	}
}

// UpdateConfig hot-reloads handshake timeout and max ClientHello buffer size.
func (m *Mux) UpdateConfig(handshakeTimeout time.Duration, maxHelloBytes int) {
	m.mu.Lock()
	if handshakeTimeout > 0 {
		m.cfg.HandshakeTimeout = handshakeTimeout
	}
	if maxHelloBytes > 0 {
		m.cfg.MaxHelloBytes = maxHelloBytes
	}
	m.mu.Unlock()
}

// FallbackListener returns a net.Listener that receives all connections not matched by an active SNI route.
func (m *Mux) FallbackListener() net.Listener {
	return m.fallback
}

// SetEnabled toggles SNI route matching. When disabled, every connection goes directly to FallbackListener.
func (m *Mux) SetEnabled(enabled bool) {
	m.mu.Lock()
	m.enabled = enabled
	m.mu.Unlock()
}

// UpdateRoutes atomically replaces the active SNI routing table while preserving active connection counts per route ID.
func (m *Mux) UpdateRoutes(routes []RouteTarget) {
	m.mu.Lock()
	defer m.mu.Unlock()

	oldByID := make(map[string]*atomic.Int64, len(m.routes))
	for _, entry := range m.routes {
		if entry.target.ID != "" {
			oldByID[entry.target.ID] = entry.active
		}
	}

	next := make(map[string]*routeEntry, len(routes))
	for _, r := range routes {
		if !r.Enabled {
			continue
		}
		host := NormalizeSNI(r.SNIHost)
		if host == "" {
			continue
		}
		r.SNIHost = host
		counter := oldByID[r.ID]
		if counter == nil {
			counter = &atomic.Int64{}
		}
		next[host] = &routeEntry{
			target: r,
			active: counter,
		}
	}
	m.routes = next
}

// Match evaluates which active route (if any) would handle the given SNI hostname.
func (m *Mux) Match(sni string) (RouteTarget, bool) {
	host := NormalizeSNI(sni)
	if host == "" {
		return RouteTarget{}, false
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.enabled {
		return RouteTarget{}, false
	}
	entry, ok := m.routes[host]
	if !ok {
		return RouteTarget{}, false
	}
	return entry.target, true
}

// Serve accepts connections on ln until ctx is cancelled or ln fails, routing each connection concurrently.
func (m *Mux) Serve(ctx context.Context, ln net.Listener) error {
	m.fallback.setAddr(ln.Addr())
	stop := context.AfterFunc(ctx, func() {
		_ = ln.Close()
		_ = m.fallback.Close()
		m.closeActiveConns()
	})
	defer stop()
	defer m.fallback.Close()
	defer m.closeActiveConns()

	var wg sync.WaitGroup
	defer wg.Wait()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			m.handleConn(ctx, c)
		}(conn)
	}
}

func (m *Mux) trackConn(c net.Conn) {
	m.mu.Lock()
	m.activeConns[c] = struct{}{}
	m.mu.Unlock()
}

func (m *Mux) untrackConn(c net.Conn) {
	m.mu.Lock()
	delete(m.activeConns, c)
	m.mu.Unlock()
}

func (m *Mux) closeActiveConns() {
	m.mu.Lock()
	conns := make([]net.Conn, 0, len(m.activeConns))
	for c := range m.activeConns {
		conns = append(conns, c)
	}
	m.activeConns = make(map[net.Conn]struct{})
	m.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (m *Mux) handleConn(ctx context.Context, conn net.Conn) {
	m.mu.RLock()
	enabled := m.enabled
	hasRoutes := len(m.routes) > 0
	handshakeTimeout := m.cfg.HandshakeTimeout
	maxHelloBytes := m.cfg.MaxHelloBytes
	dialTimeout := m.cfg.DialTimeout
	m.mu.RUnlock()

	if !enabled || !hasRoutes {
		if !m.fallback.enqueue(ctx, conn) {
			_ = conn.Close()
		}
		return
	}

	// Bound concurrent ClientHello handshakes to mitigate slowloris goroutine amplification.
	select {
	case m.handshakeSem <- struct{}{}:
	case <-ctx.Done():
		_ = conn.Close()
		return
	default:
		_ = conn.Close()
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(handshakeTimeout))
	info, raw, err := ParseClientHello(conn, maxHelloBytes)
	_ = conn.SetReadDeadline(time.Time{})
	<-m.handshakeSem
	if err != nil {
		// Timeout, EOF before payload, or oversized ClientHello: close cleanly to mitigate slowloris.
		_ = conn.Close()
		return
	}

	wrapped := &peekedConn{Conn: conn, prefix: raw}
	if !info.IsTLS || info.ServerName == "" {
		if !m.fallback.enqueue(ctx, wrapped) {
			_ = wrapped.Close()
		}
		return
	}

	m.mu.RLock()
	entry, matched := m.routes[info.ServerName]
	m.mu.RUnlock()

	if !matched {
		if !m.fallback.enqueue(ctx, wrapped) {
			_ = wrapped.Close()
		}
		return
	}

	if entry.target.DenyAll || !isRemoteAllowed(conn.RemoteAddr(), entry.target.AllowedCIDRs) {
		_ = wrapped.Close()
		return
	}

	if entry.target.MaxConnections > 0 {
		if cur := entry.active.Add(1); cur > int64(entry.target.MaxConnections) {
			entry.active.Add(-1)
			_ = wrapped.Close()
			return
		}
		defer entry.active.Add(-1)
	}

	dialCtx, cancel := context.WithTimeout(ctx, dialTimeout)
	upstream, err := m.dialer(dialCtx, entry.target)
	cancel()
	if err != nil {
		_ = wrapped.Close()
		return
	}
	m.trackConn(conn)
	m.trackConn(upstream)
	defer func() {
		m.untrackConn(upstream)
		m.untrackConn(conn)
		_ = upstream.Close()
		_ = wrapped.Close()
	}()

	bridgeConns(ctx, wrapped, upstream)
}

func isRemoteAllowed(remote net.Addr, cidrs []netip.Prefix) bool {
	if len(cidrs) == 0 {
		return true
	}
	if remote == nil {
		return false
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		host = remote.String()
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, p := range cidrs {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func bridgeConns(ctx context.Context, a, b net.Conn) {
	stop := context.AfterFunc(ctx, func() {
		_ = a.Close()
		_ = b.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.Close()
		}
	}
	go copyOne(b, a)
	go copyOne(a, b)
	wg.Wait()
}

type peekedConn struct {
	net.Conn
	prefix []byte
}

func (p *peekedConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

type chanListener struct {
	mu     sync.Mutex
	addr   net.Addr
	ch     chan net.Conn
	done   chan struct{}
	closed bool
}

func newChanListener() *chanListener {
	return &chanListener{
		ch:   make(chan net.Conn, 128),
		done: make(chan struct{}),
	}
}

func (l *chanListener) setAddr(addr net.Addr) {
	l.mu.Lock()
	l.addr = addr
	l.mu.Unlock()
}

func (l *chanListener) enqueue(ctx context.Context, conn net.Conn) bool {
	select {
	case <-l.done:
		return false
	case <-ctx.Done():
		return false
	case l.ch <- conn:
		return true
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn, ok := <-l.ch:
		if !ok {
			return nil, net.ErrClosed
		}
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.done)
	}
	l.mu.Unlock()
	return nil
}

func (l *chanListener) Addr() net.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.addr != nil {
		return l.addr
	}
	return &net.TCPAddr{}
}
