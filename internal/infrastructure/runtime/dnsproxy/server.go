package dnsproxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

const (
	// DefaultMaxEntries bounds in-memory gateway DNS audit buckets to prevent unbounded RAM growth.
	DefaultMaxEntries    = 4096
	maxConcurrentQueries = 256
	upstreamTimeout      = 2 * time.Second
)

// Event is one minute-bucketed DNS query observation served over the gateway socket.
type Event struct {
	Seq         uint64     `json:"Seq"`
	BucketStart time.Time  `json:"BucketStart"`
	SrcIP       netip.Addr `json:"SrcIP"`
	QName       string     `json:"QName"`
	QType       string     `json:"QType"`
	Action      string     `json:"Action"` // "allow", "nxdomain", "upstream_error"
	Answer      string     `json:"Answer,omitempty"`
	Hits        uint32     `json:"Hits"`
	FirstSeen   time.Time  `json:"FirstSeen"`
	LastSeen    time.Time  `json:"LastSeen"`
}

type bucketKey struct {
	bucketUnix int64
	srcIP      netip.Addr
	qname      string
	qtype      string
	action     string
}

// Aggregator buffers minute-bucketed DNS query logs with a monotonic cursor for control-plane polling.
type Aggregator struct {
	mu         sync.Mutex
	maxEntries int
	seq        uint64
	buckets    map[bucketKey]*Event
}

// NewAggregator creates a bounded DNS log aggregator.
func NewAggregator(maxEntries int) *Aggregator {
	if maxEntries <= 0 {
		maxEntries = DefaultMaxEntries
	}
	return &Aggregator{
		maxEntries: maxEntries,
		buckets:    make(map[bucketKey]*Event),
	}
}

// Record merges one DNS query observation into its 1-minute bucket.
func (a *Aggregator) Record(now time.Time, srcIP netip.Addr, qname, qtype, action, answer string) {
	if a == nil || !srcIP.IsValid() || qname == "" {
		return
	}
	now = now.UTC()
	bucket := now.Truncate(time.Minute)
	key := bucketKey{
		bucketUnix: bucket.Unix(),
		srcIP:      srcIP,
		qname:      qname,
		qtype:      qtype,
		action:     action,
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.seq++
	if existing, ok := a.buckets[key]; ok {
		existing.Seq = a.seq
		existing.Hits++
		existing.LastSeen = now
		if answer != "" {
			existing.Answer = answer
		}
		return
	}
	if len(a.buckets) >= a.maxEntries {
		a.evictOldestLocked()
	}
	a.buckets[key] = &Event{
		Seq:         a.seq,
		BucketStart: bucket,
		SrcIP:       srcIP,
		QName:       qname,
		QType:       qtype,
		Action:      action,
		Answer:      answer,
		Hits:        1,
		FirstSeen:   now,
		LastSeen:    now,
	}
}

func (a *Aggregator) evictOldestLocked() {
	var oldestKey bucketKey
	var oldestSeq uint64
	first := true
	for k, ev := range a.buckets {
		if first || ev.Seq < oldestSeq {
			oldestKey = k
			oldestSeq = ev.Seq
			first = false
		}
	}
	if !first {
		delete(a.buckets, oldestKey)
	}
}

// Snapshot returns up to limit buckets with Seq > afterSeq ordered by ascending Seq.
func (a *Aggregator) Snapshot(afterSeq uint64, limit int) ([]Event, uint64) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Event, 0, len(a.buckets))
	for _, ev := range a.buckets {
		if ev.Seq > afterSeq {
			out = append(out, *ev)
		}
	}
	slices.SortFunc(out, func(x, y Event) int {
		if x.Seq < y.Seq {
			return -1
		}
		if x.Seq > y.Seq {
			return 1
		}
		return 0
	})
	if len(out) > limit {
		out = out[:limit]
	}
	nextSeq := afterSeq
	if len(out) > 0 {
		nextSeq = out[len(out)-1].Seq
	} else if a.seq > nextSeq {
		nextSeq = a.seq
	}
	return out, nextSeq
}

type dnsLogsResponse struct {
	Events  []Event `json:"Events"`
	NextSeq uint64  `json:"NextSeq"`
}

// Register exposes GET /dns-logs on the privileged gateway HTTP mux.
func (a *Aggregator) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /dns-logs", func(w http.ResponseWriter, r *http.Request) {
		var after uint64
		if raw := r.URL.Query().Get("after"); raw != "" {
			if parsed, err := strconv.ParseUint(raw, 10, 64); err == nil {
				after = parsed
			}
		}
		limit := 500
		if raw := r.URL.Query().Get("limit"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
				limit = parsed
			}
		}
		events, nextSeq := a.Snapshot(after, limit)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(dnsLogsResponse{Events: events, NextSeq: nextSeq})
	})
}

// Fetch pulls incremental DNS query buckets from the gateway via firewall.Client.
func Fetch(ctx context.Context, client *firewall.Client, afterSeq uint64, limit int) ([]Event, uint64, error) {
	if client == nil {
		return nil, afterSeq, nil
	}
	path := fmt.Sprintf("/dns-logs?after=%d&limit=%d", afterSeq, limit)
	var resp dnsLogsResponse
	if err := client.Do(ctx, http.MethodGet, path, nil, &resp); err != nil {
		return nil, afterSeq, err
	}
	return resp.Events, resp.NextSeq, nil
}

type deviceAuth struct {
	prefixes []netip.Prefix
	domains  []string
}

func (d deviceAuth) allowsIP(ip netip.Addr) bool {
	for _, p := range d.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (d deviceAuth) allowsDomain(qname string) bool {
	for _, pattern := range d.domains {
		if domainMatches(qname, pattern) {
			return true
		}
	}
	return false
}

// domainMatches checks exact or wildcard/suffix match (e.g. pattern "corp.internal" or "*.corp.internal").
func domainMatches(qname, pattern string) bool {
	q := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(qname), "."))
	p := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(pattern), "."))
	if q == "" || p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		return strings.HasSuffix(q, suffix) && len(q) > len(suffix)
	}
	return q == p || strings.HasSuffix(q, "."+p)
}

// AnswerHook is invoked when the DNS proxy returns public A/AAAA answers so PBR can inject dynamic timeout sets.
type AnswerHook func(ctx context.Context, qname string, ips []netip.Addr, ttl time.Duration)

// Server runs the permission-aware gateway DNS proxy and updates live policy atomically.
type Server struct {
	mu            sync.RWMutex
	policy        *domain.DNSProxyPolicy
	devices       map[netip.Addr]deviceAuth
	listeners     map[string]*net.UDPConn
	agg           *Aggregator
	bindListeners bool
	nowFn         func() time.Time
	forwardFn     func(ctx context.Context, upstream string, req []byte) ([]byte, error)
	onAnswer      AnswerHook
}

// SetAnswerHook registers an optional callback notified on allowed non-private DNS answers.
func (s *Server) SetAnswerHook(fn AnswerHook) {
	s.mu.Lock()
	s.onAnswer = fn
	s.mu.Unlock()
}

// NewServer constructs a gateway DNS proxy Server. Set bindListeners=true on the real gateway daemon.
func NewServer(agg *Aggregator, bindListeners bool) *Server {
	if agg == nil {
		agg = NewAggregator(DefaultMaxEntries)
	}
	return &Server{
		devices:       make(map[netip.Addr]deviceAuth),
		listeners:     make(map[string]*net.UDPConn),
		agg:           agg,
		bindListeners: bindListeners,
		nowFn:         time.Now,
		forwardFn:     defaultForwardUDP,
	}
}

// Aggregator returns the bounded DNS audit event aggregator.
func (s *Server) Aggregator() *Aggregator {
	return s.agg
}

// Register installs GET /dns-logs on the gateway mux.
func (s *Server) Register(mux *http.ServeMux) {
	s.agg.Register(mux)
}

// ApplySnapshot atomically updates per-tunnel-IP authorization and reconciles gateway tunnel UDP listeners.
func (s *Server) ApplySnapshot(ctx context.Context, snap domain.Snapshot) error {
	devMap := make(map[netip.Addr]deviceAuth, len(snap.Devices)*2)
	for _, d := range snap.Devices {
		prefixes := make([]netip.Prefix, 0, len(d.Destinations)+len(d.PortRules)+len(d.ICMPDestinations))
		prefixes = append(prefixes, d.Destinations...)
		for _, pr := range d.PortRules {
			prefixes = append(prefixes, pr.Prefix)
		}
		prefixes = append(prefixes, d.ICMPDestinations...)
		auth := deviceAuth{
			prefixes: prefixes,
			domains:  slices.Clone(d.AllowedDomains),
		}
		if d.TunnelIP.IsValid() {
			devMap[d.TunnelIP] = auth
		}
		if d.TunnelIPv6.IsValid() {
			devMap[d.TunnelIPv6] = auth
		}
	}

	var nextPolicy *domain.DNSProxyPolicy
	if snap.DNSProxy != nil && snap.DNSProxy.Enabled {
		cp := *snap.DNSProxy
		if cp.ListenPort == 0 {
			cp.ListenPort = 53
		}
		cp.Upstreams = slices.Clone(cp.Upstreams)
		cp.PrivateDomains = slices.Clone(cp.PrivateDomains)
		cp.TunnelGateways = slices.Clone(cp.TunnelGateways)
		nextPolicy = &cp
	}

	s.mu.Lock()
	s.devices = devMap
	s.policy = nextPolicy
	shouldBind := s.bindListeners
	var desiredAddrs map[string]bool
	if shouldBind && nextPolicy != nil {
		desiredAddrs = make(map[string]bool, len(nextPolicy.TunnelGateways))
		for _, gw := range nextPolicy.TunnelGateways {
			desiredAddrs[net.JoinHostPort(gw.String(), strconv.Itoa(int(nextPolicy.ListenPort)))] = true
		}
	}
	for addr, conn := range s.listeners {
		if !desiredAddrs[addr] {
			_ = conn.Close()
			delete(s.listeners, addr)
		}
	}
	for addr := range desiredAddrs {
		if _, ok := s.listeners[addr]; ok {
			continue
		}
		udpAddr, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			log.Printf("dnsproxy: resolve %s: %v", addr, err)
			continue
		}
		conn, err := net.ListenUDP("udp", udpAddr)
		if err != nil {
			log.Printf("dnsproxy: listen %s: %v", addr, err)
			continue
		}
		s.listeners[addr] = conn
		go s.serveUDP(conn)
	}
	s.mu.Unlock()
	return nil
}

// Close shuts down all active UDP listeners cleanly.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for addr, conn := range s.listeners {
		_ = conn.Close()
		delete(s.listeners, addr)
	}
	return nil
}

func (s *Server) serveUDP(conn *net.UDPConn) {
	sem := make(chan struct{}, maxConcurrentQueries)
	buf := make([]byte, MaxUDPPacketSize)
	for {
		n, remote, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			// Drop excess DNS queries under flood to cap goroutines and ephemeral UDP sockets.
			continue
		}
		packet := slices.Clone(buf[:n])
		srcIP := remote.Addr().Unmap()
		go func() {
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), upstreamTimeout*2)
			defer cancel()
			resp := s.HandlePacket(ctx, srcIP, packet)
			if len(resp) > 0 {
				_, _ = conn.WriteToUDPAddrPort(resp, remote)
			}
		}()
	}
}

// HandlePacket evaluates authorization for a single DNS query packet from srcIP and returns the wire response.
func (s *Server) HandlePacket(ctx context.Context, srcIP netip.Addr, req []byte) []byte {
	q, err := ParseQuery(req)
	if err != nil {
		return BuildHeaderError(req, RCodeFormErr)
	}

	s.mu.RLock()
	policy := s.policy
	auth, known := s.devices[srcIP]
	nowFn := s.nowFn
	forwardFn := s.forwardFn
	s.mu.RUnlock()

	if policy == nil || !policy.Enabled || !known {
		resp, _ := BuildResponse(req, q, RCodeRefused, nil, 0)
		return resp
	}

	qtypeStr := QTypeName(q.Type)
	isPrivate := false
	for _, priv := range policy.PrivateDomains {
		if domainMatches(q.Name, priv) {
			isPrivate = true
			break
		}
	}

	if policy.EnforceAuthorization && isPrivate {
		domainAllowed := auth.allowsDomain(q.Name)
		upResp, upErr := queryUpstreams(ctx, policy.Upstreams, req, forwardFn)
		if upErr != nil {
			if !domainAllowed {
				s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "nxdomain", "")
				resp, _ := BuildResponse(req, q, RCodeNXDomain, nil, 0)
				return resp
			}
			s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "upstream_error", "")
			resp, _ := BuildResponse(req, q, RCodeServFail, nil, 0)
			return resp
		}
		rcode, ips, parseErr := ExtractAnswerIPs(upResp)
		if parseErr != nil {
			s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "upstream_error", "")
			resp, _ := BuildResponse(req, q, RCodeServFail, nil, 0)
			return resp
		}
		if rcode == RCodeNXDomain {
			s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "nxdomain", "")
			return upResp
		}
		allowedIPs := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			if auth.allowsIP(ip) {
				allowedIPs = append(allowedIPs, ip)
			}
		}
		if !domainAllowed && len(allowedIPs) == 0 {
			s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "nxdomain", "")
			resp, _ := BuildResponse(req, q, RCodeNXDomain, nil, 0)
			return resp
		}
		// When upstream returned a mix of authorized and unauthorized IPs for a non-domain-whitelisted query,
		// return only the authorized IPs.
		if len(ips) > 0 && len(allowedIPs) < len(ips) && !domainAllowed {
			filteredResp, err := BuildResponse(req, q, RCodeNoError, allowedIPs, 60)
			if err == nil {
				s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "allow", formatAnswers(allowedIPs))
				return filteredResp
			}
		}
		ans := ips
		if len(allowedIPs) > 0 {
			ans = allowedIPs
		}
		s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "allow", formatAnswers(ans))
		return upResp
	}

	upResp, upErr := queryUpstreams(ctx, policy.Upstreams, req, forwardFn)
	if upErr != nil {
		s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "upstream_error", "")
		resp, _ := BuildResponse(req, q, RCodeServFail, nil, 0)
		return resp
	}
	_, ips, minTTL, _ := ExtractAnswerIPsWithTTL(upResp)
	s.agg.Record(nowFn(), srcIP, q.Name, qtypeStr, "allow", formatAnswers(ips))
	s.mu.RLock()
	hook := s.onAnswer
	s.mu.RUnlock()
	if hook != nil && !isPrivate && len(ips) > 0 {
		ttl := time.Duration(minTTL) * time.Second
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		hook(ctx, q.Name, ips, ttl)
	}
	return upResp
}

func formatAnswers(ips []netip.Addr) string {
	if len(ips) == 0 {
		return ""
	}
	parts := make([]string, 0, min(len(ips), 4))
	for i, ip := range ips {
		if i >= 4 {
			break
		}
		parts = append(parts, ip.String())
	}
	return strings.Join(parts, ",")
}

func queryUpstreams(ctx context.Context, upstreams []string, req []byte, forwardFn func(context.Context, string, []byte) ([]byte, error)) ([]byte, error) {
	var lastErr error
	for _, up := range upstreams {
		resp, err := forwardFn(ctx, up, req)
		if err == nil && len(resp) >= 12 {
			return resp, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no upstream DNS servers configured")
	}
	return nil, lastErr
}

func defaultForwardUDP(ctx context.Context, upstream string, req []byte) ([]byte, error) {
	dialer := net.Dialer{Timeout: upstreamTimeout}
	conn, err := dialer.DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(upstreamTimeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, MaxUDPPacketSize)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}
