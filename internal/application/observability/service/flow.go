package service

import (
	"bytes"
	"context"
	"encoding/csv"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	obssvc "github.com/goairix/openvpn/internal/domain/observability/service"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// FlowGatewayReader pulls incremental aggregated flow buckets from the gateway data plane.
type FlowGatewayReader interface {
	FetchFlows(ctx context.Context, afterSeq uint64, limit int) ([]obsmodel.GatewayFlowEvent, uint64, error)
}

// FlowBatchHook receives newly persisted flow records for downstream real-time anomaly detection.
type FlowBatchHook func(ctx context.Context, records []obsmodel.FlowLogRecord)

// FlowLogService collects, enriches, queries, exports, and retains connection-level VPN flow logs.
type FlowLogService struct {
	repo   obsrepo.FlowLogRepository
	uow    sharedport.PolicyUnitOfWork
	reader FlowGatewayReader
	clock  sharedport.Clock

	mu        sync.Mutex
	lastSeq   uint64
	lastPurge time.Time
	hook      FlowBatchHook
}

// NewFlowLogService constructs a FlowLogService. reader may be nil in tests.
func NewFlowLogService(
	repo obsrepo.FlowLogRepository,
	uow sharedport.PolicyUnitOfWork,
	reader FlowGatewayReader,
	clock sharedport.Clock,
) *FlowLogService {
	return &FlowLogService{
		repo:   repo,
		uow:    uow,
		reader: reader,
		clock:  clock,
	}
}

// SetBatchHook registers an optional callback invoked after each collected flow batch is persisted.
func (s *FlowLogService) SetBatchHook(hook FlowBatchHook) {
	s.mu.Lock()
	s.hook = hook
	s.mu.Unlock()
}

// ReadConfig returns the current flow audit mode and retention period.
func (s *FlowLogService) ReadConfig(ctx context.Context) (obsmodel.FlowAuditConfig, error) {
	return s.repo.ReadFlowAuditConfig(ctx)
}

// SaveConfig validates and persists flow audit settings inside an atomic policy transaction.
func (s *FlowLogService) SaveConfig(ctx context.Context, actorID string, cfg obsmodel.FlowAuditConfig) (obsmodel.FlowAuditConfig, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return obsmodel.FlowAuditConfig{}, err
	}
	action := fmt.Sprintf("flow_audit.configure mode=%s retention=%d", cfg.Mode, cfg.RetentionDays)
	if err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.repo.SaveFlowAuditConfig(txCtx, cfg)
	}); err != nil {
		return obsmodel.FlowAuditConfig{}, err
	}
	return cfg, nil
}

// Query returns filtered, paginated connection-level flow logs.
func (s *FlowLogService) Query(ctx context.Context, filter obsmodel.FlowLogFilter) (obsmodel.FlowLogPage, error) {
	if filter.Page <= 0 {
		filter.Page = 1
	}
	if filter.PageSize <= 0 {
		filter.PageSize = 50
	}
	if filter.PageSize > 200 {
		filter.PageSize = 200
	}
	return s.repo.QueryFlowLogs(ctx, filter)
}

// ExportCSV exports up to 5,000 matching flow logs as UTF-8 BOM CSV with formula-injection neutralization.
func (s *FlowLogService) ExportCSV(ctx context.Context, filter obsmodel.FlowLogFilter) ([]byte, error) {
	filter.Page = 1
	filter.PageSize = 5000
	page, err := s.repo.QueryFlowLogs(ctx, filter)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	_, _ = buf.Write([]byte("\xef\xbb\xbf"))
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{
		"时间桶(UTC)", "动作", "协议", "源隧道IP", "目标IP", "目标端口",
		"用户", "设备", "命中次数", "首次时间(UTC)", "末次时间(UTC)",
	}); err != nil {
		return nil, err
	}
	for _, r := range page.Items {
		if err := w.Write([]string{
			obssvc.SanitizeCSVCell(r.BucketStart.UTC().Format(time.RFC3339)),
			obssvc.SanitizeCSVCell(r.Action),
			obssvc.SanitizeCSVCell(r.Protocol),
			obssvc.SanitizeCSVCell(r.SrcTunnelIP),
			obssvc.SanitizeCSVCell(r.DstIP),
			strconv.Itoa(int(r.DstPort)),
			obssvc.SanitizeCSVCell(r.Username),
			obssvc.SanitizeCSVCell(r.DeviceName),
			strconv.FormatUint(uint64(r.Hits), 10),
			obssvc.SanitizeCSVCell(r.FirstSeen.UTC().Format(time.RFC3339)),
			obssvc.SanitizeCSVCell(r.LastSeen.UTC().Format(time.RFC3339)),
		}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CollectOnce pulls incremental flow buckets from the gateway, enriches user/device metadata, persists them,
// runs retention cleanup periodically, and triggers the optional downstream anomaly hook.
func (s *FlowLogService) CollectOnce(ctx context.Context) (int, error) {
	if s == nil || s.repo == nil {
		return 0, nil
	}
	cfg, err := s.repo.ReadFlowAuditConfig(ctx)
	if err != nil {
		return 0, err
	}
	now := s.clock.Now().UTC()

	s.mu.Lock()
	afterSeq := s.lastSeq
	shouldPurge := s.lastPurge.IsZero() || now.Sub(s.lastPurge) >= time.Hour
	hook := s.hook
	s.mu.Unlock()

	if shouldPurge {
		retention := cfg.RetentionDays
		if retention <= 0 {
			retention = obsmodel.DefaultFlowRetentionDays
		}
		if purgeErr := s.repo.PurgeOldFlowLogs(ctx, now.Add(-time.Duration(retention)*24*time.Hour)); purgeErr == nil {
			s.mu.Lock()
			s.lastPurge = now
			s.mu.Unlock()
		}
	}

	if s.reader == nil || cfg.Mode == obsmodel.FlowAuditModeOff {
		return 0, nil
	}
	events, nextSeq, err := s.reader.FetchFlows(ctx, afterSeq, 500)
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
	records := make([]obsmodel.FlowLogRecord, 0, len(events))
	for _, ev := range events {
		owner := owners[ev.SrcIP]
		records = append(records, obsmodel.FlowLogRecord{
			GatewayID:   "default",
			BucketStart: ev.BucketStart,
			Action:      ev.Action,
			Protocol:    ev.Protocol,
			SrcTunnelIP: ev.SrcIP,
			DstIP:       ev.DstIP,
			DstPort:     ev.DstPort,
			DeviceID:    owner.DeviceID,
			UserID:      owner.UserID,
			Username:    owner.Username,
			DeviceName:  owner.DeviceName,
			Hits:        ev.Hits,
			FirstSeen:   ev.FirstSeen,
			LastSeen:    ev.LastSeen,
		})
	}
	if err := s.repo.UpsertFlowLogs(ctx, records); err != nil {
		return 0, err
	}
	s.mu.Lock()
	if nextSeq > s.lastSeq {
		s.lastSeq = nextSeq
	}
	s.mu.Unlock()

	if hook != nil {
		hook(ctx, records)
	}
	return len(records), nil
}

// RunLoop polls the gateway for new flow buckets every 30 seconds until ctx is cancelled.
func (s *FlowLogService) RunLoop(ctx context.Context) {
	if s == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if _, err := s.CollectOnce(reqCtx); err != nil && ctx.Err() == nil {
			log.Printf("flowlog collect: %v", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
