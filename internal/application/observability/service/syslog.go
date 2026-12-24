package service

import (
	"context"
	"fmt"
	"strconv"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsport "github.com/goairix/openvpn/internal/domain/observability/port"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// SyslogService manages SIEM RFC 5424 forwarding configuration, connectivity probes, and event emission.
type SyslogService struct {
	repo  obsrepo.SyslogRepository
	uow   sharedport.PolicyUnitOfWork
	sink  obsport.SyslogSink
	clock sharedport.Clock
}

// NewSyslogService constructs a SyslogService.
func NewSyslogService(
	repo obsrepo.SyslogRepository,
	uow sharedport.PolicyUnitOfWork,
	sink obsport.SyslogSink,
	clock sharedport.Clock,
) *SyslogService {
	return &SyslogService{
		repo:  repo,
		uow:   uow,
		sink:  sink,
		clock: clock,
	}
}

// Reload loads persisted Syslog configuration into the live asynchronous sink.
func (s *SyslogService) Reload(ctx context.Context) error {
	if s == nil || s.repo == nil || s.sink == nil {
		return nil
	}
	cfg, err := s.repo.ReadSyslogConfig(ctx)
	if err != nil {
		return err
	}
	s.sink.Configure(cfg)
	return nil
}

// ReadStatus returns the persisted Syslog config alongside live delivery metrics.
func (s *SyslogService) ReadStatus(ctx context.Context) (obsmodel.SyslogStatusResponse, error) {
	cfg, err := s.repo.ReadSyslogConfig(ctx)
	if err != nil {
		return obsmodel.SyslogStatusResponse{}, err
	}
	var stats obsmodel.SyslogStats
	if s.sink != nil {
		stats = s.sink.Stats()
	}
	return obsmodel.SyslogStatusResponse{
		Config: cfg,
		Stats:  stats,
	}, nil
}

// SaveConfig validates, persists, and hot-reloads Syslog forwarding settings.
func (s *SyslogService) SaveConfig(ctx context.Context, actorID string, cfg obsmodel.SyslogConfig) (obsmodel.SyslogStatusResponse, error) {
	if err := cfg.NormalizeAndValidate(); err != nil {
		return obsmodel.SyslogStatusResponse{}, err
	}
	action := fmt.Sprintf("syslog.configure enabled=%v proto=%s host=%s:%d categories=%d",
		cfg.Enabled, cfg.Protocol, cfg.Host, cfg.Port, len(cfg.Categories))
	if err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.repo.SaveSyslogConfig(txCtx, cfg)
	}); err != nil {
		return obsmodel.SyslogStatusResponse{}, err
	}
	if s.sink != nil {
		s.sink.Configure(cfg)
	}
	return s.ReadStatus(ctx)
}

// Test sends a synchronous RFC 5424 connectivity test event and returns elapsed milliseconds.
func (s *SyslogService) Test(ctx context.Context, cfg obsmodel.SyslogConfig) (int64, error) {
	cfg.Enabled = true
	if len(cfg.Categories) == 0 {
		cfg.Categories = []string{obsmodel.SyslogCategoryAudit}
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		return 0, err
	}
	if s.sink == nil {
		return 0, sharederr.ErrUnavailable.WithMessage("Syslog 分发器未初始化")
	}
	latency, err := s.sink.SendSync(ctx, cfg, obsmodel.SyslogEvent{
		Category: obsmodel.SyslogCategoryAudit,
		Severity: obsmodel.SyslogSeverityInfo,
		MsgID:    "syslog-test",
		Message:  "GoAirix OpenVPN Syslog RFC 5424 connectivity test",
		Fields: map[string]string{
			"category": "test",
			"proto":    cfg.Protocol,
		},
		At: s.clock.Now().UTC(),
	})
	if err != nil {
		return 0, sharederr.ErrValidation.WithMessageWrap(fmt.Sprintf("Syslog 连通性测试失败：%v", err), err)
	}
	return latency.Milliseconds(), nil
}

// EmitAudit forwards one committed administrative audit entry to Syslog when enabled.
func (s *SyslogService) EmitAudit(at time.Time, actor, action string) {
	if s == nil || s.sink == nil {
		return
	}
	s.sink.Enqueue(obsmodel.SyslogEvent{
		Category: obsmodel.SyslogCategoryAudit,
		Severity: obsmodel.SyslogSeverityNotice,
		MsgID:    "audit",
		Message:  fmt.Sprintf("actor=%s action=%s", actor, action),
		Fields: map[string]string{
			"category": "audit",
			"actor":    actor,
			"action":   action,
		},
		At: at,
	})
}

// EmitFlows forwards newly collected NFLOG connection buckets to Syslog when enabled.
func (s *SyslogService) EmitFlows(records []obsmodel.FlowLogRecord) {
	if s == nil || s.sink == nil || len(records) == 0 {
		return
	}
	for _, r := range records {
		sev := obsmodel.SyslogSeverityInfo
		if r.Action == "deny" {
			sev = obsmodel.SyslogSeverityWarning
		}
		s.sink.Enqueue(obsmodel.SyslogEvent{
			Category: obsmodel.SyslogCategoryFlow,
			Severity: sev,
			MsgID:    "flow-" + r.Action,
			Message:  fmt.Sprintf("vpn flow %s %s %s -> %s:%d hits=%d user=%s", r.Action, r.Protocol, r.SrcTunnelIP, r.DstIP, r.DstPort, r.Hits, r.Username),
			Fields: map[string]string{
				"category": "flow",
				"gateway":  r.GatewayID,
				"action":   r.Action,
				"proto":    r.Protocol,
				"src_ip":   r.SrcTunnelIP,
				"dst_ip":   r.DstIP,
				"dst_port": strconv.Itoa(int(r.DstPort)),
				"hits":     strconv.FormatUint(uint64(r.Hits), 10),
				"user":     r.Username,
				"device":   r.DeviceName,
			},
			At: r.LastSeen,
		})
	}
}

// EmitAlert forwards platform alerts and security anomalies to Syslog when enabled.
func (s *SyslogService) EmitAlert(msg obsmodel.AlertMessage) {
	if s == nil || s.sink == nil {
		return
	}
	cat := obsmodel.SyslogCategoryAlert
	sev := obsmodel.SyslogSeverityWarning
	if msg.Event == obsmodel.AlertSecurityAnomaly {
		cat = obsmodel.SyslogCategoryAnomaly
		sev = obsmodel.SyslogSeverityError
	}
	s.sink.Enqueue(obsmodel.SyslogEvent{
		Category: cat,
		Severity: sev,
		MsgID:    string(msg.Event),
		Message:  fmt.Sprintf("%s: %s", msg.Title, msg.Body),
		Fields: map[string]string{
			"category":    cat,
			"event":       string(msg.Event),
			"fingerprint": msg.Fingerprint,
		},
		At: msg.At,
	})
}
