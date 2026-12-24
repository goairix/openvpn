package service

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// DNSLookupFunc resolves IPv4 A records for domain using optional custom DNS servers.
type DNSLookupFunc func(ctx context.Context, domain string, servers []netip.Addr) ([]netip.Addr, error)

// FQDNRefreshSummary describes the outcome of one FQDN resolution pass.
type FQDNRefreshSummary struct {
	DomainsChecked int
	ResolvedCount  int
	RejectedCount  int
	PolicyChanged  bool
	PolicyVersion  uint64
	Errors         map[string]string `json:",omitempty"`
}

// FQDNResolvedReader exposes active domain-to-prefix mappings for simulation and policy compilation.
type FQDNResolvedReader interface {
	ActiveResolvedMap(ctx context.Context) (map[string][]netip.Prefix, error)
}

// FQDNResolverService resolves domain-based network resources asynchronously without holding MutationMu.
type FQDNResolverService struct {
	repo          accessrepo.FQDNRepository
	uow           sharedport.PolicyUnitOfWork
	audit         AuditRecorder
	clock         sharedport.Clock
	lookup        DNSLookupFunc
	customLookup  bool
	syncDynamic   func(ctx context.Context, actor, reason string) (bool, uint64, error)
	publishSilent func(ctx context.Context)
	refreshMu     sync.Mutex
}

// NewFQDNResolverService constructs an FQDNResolverService. lookup defaults to DefaultDNSLookup when nil.
func NewFQDNResolverService(
	repo accessrepo.FQDNRepository,
	uow sharedport.PolicyUnitOfWork,
	audit AuditRecorder,
	clock sharedport.Clock,
	lookup DNSLookupFunc,
	syncDynamic func(ctx context.Context, actor, reason string) (bool, uint64, error),
	publishSilent func(ctx context.Context),
) *FQDNResolverService {
	custom := lookup != nil
	if lookup == nil {
		lookup = DefaultDNSLookup
	}
	return &FQDNResolverService{
		repo:          repo,
		uow:           uow,
		audit:         audit,
		clock:         clock,
		lookup:        lookup,
		customLookup:  custom,
		syncDynamic:   syncDynamic,
		publishSilent: publishSilent,
	}
}

// DefaultDNSLookup resolves IPv4 addresses via optional custom UDP/53 servers or the host resolver.
func DefaultDNSLookup(ctx context.Context, domain string, servers []netip.Addr) ([]netip.Addr, error) {
	return lookupDNS(ctx, domain, servers, "ip4")
}

func lookupDNS(ctx context.Context, domain string, servers []netip.Addr, network string) ([]netip.Addr, error) {
	if len(servers) == 0 {
		return net.DefaultResolver.LookupNetIP(ctx, network, domain)
	}
	var lastErr error
	for _, srv := range servers {
		srvAddr := net.JoinHostPort(srv.String(), "53")
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dialCtx, "udp", srvAddr)
			},
		}
		ips, err := r.LookupNetIP(ctx, network, domain)
		if err == nil {
			return ips, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// ReadConfig returns the current FQDN resolution settings.
func (s *FQDNResolverService) ReadConfig(ctx context.Context) (accessmodel.FQDNConfig, error) {
	cfg, _, _, err := s.repo.ReadFQDNConfig(ctx)
	if err != nil {
		return accessmodel.FQDNConfig{}, err
	}
	if cfg.RefreshIntervalSeconds == 0 {
		cfg.RefreshIntervalSeconds = accessmodel.DefaultFQDNRefreshSeconds
	}
	if cfg.GraceSeconds == 0 {
		cfg.GraceSeconds = accessmodel.DefaultFQDNGraceSeconds
	}
	return cfg, nil
}

// SaveConfig validates and persists FQDN resolution settings.
func (s *FQDNResolverService) SaveConfig(ctx context.Context, actorID string, cfg accessmodel.FQDNConfig) (accessmodel.FQDNConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return accessmodel.FQDNConfig{}, err
	}
	action := fmt.Sprintf("fqdn.configure refresh=%d grace=%d servers=%d",
		int(cfg.EffectiveRefresh()/time.Second),
		int(cfg.EffectiveGrace()/time.Second),
		len(cfg.DNSServers),
	)
	if err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.repo.SaveFQDNConfig(txCtx, cfg)
	}); err != nil {
		return accessmodel.FQDNConfig{}, err
	}
	return s.ReadConfig(ctx)
}

// ListResolutions returns all currently active (including grace-retained) FQDN IPv4 resolutions.
func (s *FQDNResolverService) ListResolutions(ctx context.Context) ([]accessmodel.FQDNResolution, error) {
	if s == nil || s.repo == nil {
		return nil, nil
	}
	return s.repo.LoadActiveResolutions(ctx, s.clock.Now().UTC())
}

// ActiveResolvedMap builds the map[domain][]netip.Prefix (/32 or /128) consumed by policy compilation and simulation.
func (s *FQDNResolverService) ActiveResolvedMap(ctx context.Context) (map[string][]netip.Prefix, error) {
	rows, err := s.ListResolutions(ctx)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	out := make(map[string][]netip.Prefix)
	for _, row := range rows {
		ip := row.IP.Unmap()
		var p netip.Prefix
		switch {
		case ip.Is4():
			p = netip.PrefixFrom(ip, 32)
		case ip.Is6():
			p = netip.PrefixFrom(ip, 128)
		default:
			continue
		}
		if !slices.Contains(out[row.Domain], p) {
			out[row.Domain] = append(out[row.Domain], p)
		}
	}
	for dom := range out {
		slices.SortFunc(out[dom], func(a, b netip.Prefix) int {
			return a.Addr().Compare(b.Addr())
		})
	}
	return out, nil
}

// RefreshNow executes one full resolution pass for all configured FQDN domains without holding MutationMu.
func (s *FQDNResolverService) RefreshNow(ctx context.Context, actorID string) (FQDNRefreshSummary, error) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()

	cfg, domains, tunnelPools, err := s.repo.ReadFQDNConfig(ctx)
	if err != nil {
		return FQDNRefreshSummary{}, err
	}
	now := s.clock.Now().UTC()
	graceUntil := now.Add(cfg.EffectiveGrace())
	summary := FQDNRefreshSummary{
		DomainsChecked: len(domains),
	}

	if len(domains) > 0 {
		errMap := make(map[string]string)
		for _, dom := range domains {
			lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			var (
				ips       []netip.Addr
				lookupErr error
			)
			if !s.customLookup && cfg.EnableIPv6 {
				ips, lookupErr = lookupDNS(lookupCtx, dom, cfg.DNSServers, "ip")
			} else {
				ips, lookupErr = s.lookup(lookupCtx, dom, cfg.DNSServers)
			}
			cancel()
			if lookupErr != nil {
				errMap[dom] = lookupErr.Error()
				continue
			}
			safe := make([]netip.Addr, 0, len(ips))
			for _, ip := range ips {
				ip = ip.Unmap()
				if ip.Is6() && !cfg.EnableIPv6 {
					continue
				}
				if !accessmodel.IsSafeFQDNTargetIP(ip, tunnelPools...) {
					summary.RejectedCount++
					continue
				}
				if !slices.Contains(safe, ip) {
					safe = append(safe, ip)
				}
			}
			if len(safe) > 0 {
				if err := s.repo.UpsertResolutions(ctx, dom, safe, now, graceUntil); err != nil {
					return summary, err
				}
				summary.ResolvedCount += len(safe)
			}
		}
		if len(errMap) > 0 {
			summary.Errors = errMap
		}
	}

	if err := s.repo.PruneExpiredResolutions(ctx, now); err != nil {
		return summary, err
	}

	if s.syncDynamic != nil {
		changed, ver, syncErr := s.syncDynamic(ctx, actorID, "fqdn")
		if syncErr != nil {
			return summary, syncErr
		}
		summary.PolicyChanged = changed
		summary.PolicyVersion = ver
		if changed && s.publishSilent != nil {
			s.publishSilent(ctx)
		}
	}

	if actorID != "" && actorID != "system" && s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("fqdn.refresh domains=%d resolved=%d rejected=%d",
			summary.DomainsChecked, summary.ResolvedCount, summary.RejectedCount))
	}
	return summary, nil
}

// RunLoop periodically resolves configured FQDN resources until ctx is cancelled.
func (s *FQDNResolverService) RunLoop(ctx context.Context) {
	if s == nil || s.repo == nil {
		return
	}
	for {
		interval := accessmodel.DefaultFQDNRefreshSeconds * time.Second
		if cfg, domains, _, err := s.repo.ReadFQDNConfig(ctx); err == nil {
			interval = cfg.EffectiveRefresh()
			if len(domains) > 0 {
				reqCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				if _, err := s.RefreshNow(reqCtx, "system"); err != nil && ctx.Err() == nil {
					log.Printf("fqdn refresh: %v", err)
				}
				cancel()
			}
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// ParseDNSServerStrings converts textual IPv4 strings into netip.Addr slices.
func ParseDNSServerStrings(values []string) ([]netip.Addr, error) {
	if len(values) == 0 {
		return nil, nil
	}
	out := make([]netip.Addr, 0, len(values))
	for _, raw := range values {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		ip, err := netip.ParseAddr(trimmed)
		if err != nil {
			return nil, fmt.Errorf("无效的 DNS 服务器地址 %q", raw)
		}
		out = append(out, ip.Unmap())
	}
	return out, nil
}
