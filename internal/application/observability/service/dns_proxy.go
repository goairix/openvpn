package service

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// DNSGatewayReader pulls incremental aggregated DNS query buckets from the gateway data plane.
type DNSGatewayReader interface {
	FetchDNSLogs(ctx context.Context, afterSeq uint64, limit int) ([]obsmodel.GatewayDNSEvent, uint64, error)
}

// DNSProxyService manages gateway private DNS proxy configuration and DNS audit log collection/querying.
type DNSProxyService struct {
	repo   obsrepo.DNSLogRepository
	uow    sharedport.PolicyUnitOfWork
	reader DNSGatewayReader
	clock  sharedport.Clock

	mu        sync.Mutex
	lastSeq   uint64
	lastPurge time.Time
}

// NewDNSProxyService constructs a DNSProxyService.
func NewDNSProxyService(
	repo obsrepo.DNSLogRepository,
	uow sharedport.PolicyUnitOfWork,
	reader DNSGatewayReader,
	clock sharedport.Clock,
) *DNSProxyService {
	return &DNSProxyService{
		repo:   repo,
		uow:    uow,
		reader: reader,
		clock:  clock,
	}
}

// ReadConfig returns the current gateway private DNS proxy configuration.
func (s *DNSProxyService) ReadConfig(ctx context.Context) (obsmodel.DNSProxyConfig, error) {
	return s.repo.ReadDNSProxyConfig(ctx)
}

// SaveConfig validates and atomically persists gateway DNS proxy settings inside a policy transaction.
func (s *DNSProxyService) SaveConfig(ctx context.Context, actorID string, cfg obsmodel.DNSProxyConfig) (obsmodel.DNSProxyConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return obsmodel.DNSProxyConfig{}, err
	}
	action := fmt.Sprintf("dns_proxy.configure enabled=%t port=%d enforce=%t retention=%d",
		cfg.Enabled, cfg.ListenPort, cfg.EnforceAuthorization, cfg.RetentionDays)
	if err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.repo.SaveDNSProxyConfig(txCtx, cfg)
	}); err != nil {
		return obsmodel.DNSProxyConfig{}, err
	}
	return cfg, nil
}

// Query returns filtered, paginated DNS query audit logs.
func (s *DNSProxyService) Query(ctx context.Context, filter obsmodel.DNSQueryLogFilter) (obsmodel.DNSQueryLogPage, error) {
	if filter.Page <= 0 {
		filter.Page = 1
	}
	if filter.PageSize <= 0 {
		filter.PageSize = 50
	}
	if filter.PageSize > 200 {
		filter.PageSize = 200
	}
	return s.repo.QueryDNSLogs(ctx, filter)
}

// CollectOnce polls incremental DNS buckets from the gateway, enriches user/device identity, persists them, and enforces retention.
func (s *DNSProxyService) CollectOnce(ctx context.Context) (int, error) {
	if s == nil || s.repo == nil {
		return 0, nil
	}
	cfg, err := s.repo.ReadDNSProxyConfig(ctx)
	if err != nil {
		return 0, err
	}
	now := s.clock.Now().UTC()

	s.mu.Lock()
	afterSeq := s.lastSeq
	shouldPurge := s.lastPurge.IsZero() || now.Sub(s.lastPurge) >= time.Hour
	s.mu.Unlock()

	if shouldPurge {
		retention := cfg.RetentionDays
		if retention <= 0 {
			retention = obsmodel.DefaultDNSLogRetentionDays
		}
		if purgeErr := s.repo.PurgeOldDNSLogs(ctx, now.Add(-time.Duration(retention)*24*time.Hour)); purgeErr == nil {
			s.mu.Lock()
			s.lastPurge = now
			s.mu.Unlock()
		}
	}

	if s.reader == nil || !cfg.Enabled {
		return 0, nil
	}
	events, nextSeq, err := s.reader.FetchDNSLogs(ctx, afterSeq, 500)
	if err != nil {
		return 0, err
	}
	if len(events) == 0 {
		if nextSeq > afterSeq {
			s.mu.Lock()
			s.lastSeq = nextSeq
			s.mu.Unlock()
		}
		return 0, nil
	}

	owners, err := s.repo.DeviceOwnersByTunnelIP(ctx)
	if err != nil {
		return 0, err
	}
	records := make([]obsmodel.DNSQueryLogRecord, 0, len(events))
	for _, ev := range events {
		owner := owners[ev.SrcIP]
		records = append(records, obsmodel.DNSQueryLogRecord{
			GatewayID:   "default",
			BucketStart: ev.BucketStart,
			SrcTunnelIP: ev.SrcIP,
			QName:       ev.QName,
			QType:       ev.QType,
			Action:      ev.Action,
			Answer:      ev.Answer,
			DeviceID:    owner.DeviceID,
			UserID:      owner.UserID,
			Username:    owner.Username,
			DeviceName:  owner.DeviceName,
			Hits:        ev.Hits,
			FirstSeen:   ev.FirstSeen,
			LastSeen:    ev.LastSeen,
		})
	}
	if err := s.repo.UpsertDNSLogs(ctx, records); err != nil {
		return 0, err
	}
	s.mu.Lock()
	if nextSeq > s.lastSeq {
		s.lastSeq = nextSeq
	}
	s.mu.Unlock()
	return len(records), nil
}

// RunLoop polls the gateway for new DNS query buckets every 30 seconds until ctx is cancelled.
func (s *DNSProxyService) RunLoop(ctx context.Context) {
	if s == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if _, err := s.CollectOnce(reqCtx); err != nil && ctx.Err() == nil {
			log.Printf("dnslog collect: %v", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
