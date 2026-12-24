package service

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	obssvc "github.com/goairix/openvpn/internal/domain/observability/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

// AnomalyIsolator triggers immediate gateway isolation or clean policy republication on unisolate.
type AnomalyIsolator interface {
	IsolateDevices(ctx context.Context, ips []netip.Addr) error
	Publish(ctx context.Context) error
}

// AnomalyAuditRecorder appends lightweight audit events without bumping policy snapshots.
type AnomalyAuditRecorder interface {
	RecordAudit(ctx context.Context, actor, action string) error
}

// AnomalyService orchestrates behavioral anomaly detection, deduplication, alerting, optional isolation, and admin resolution.
type AnomalyService struct {
	repo          obsrepo.AnomalyRepository
	flows         obsrepo.FlowLogRepository
	uow           sharedport.PolicyUnitOfWork
	audit         AnomalyAuditRecorder
	alerts        *AlertService
	isolator      AnomalyIsolator
	countryLookup func(netip.Addr) string
	ids           sharedport.IDGenerator
	clock         sharedport.Clock

	mu         sync.Mutex
	recentSess []obsmodel.SessionObservation
}

// NewAnomalyService constructs an AnomalyService. isolator, alerts, audit, and countryLookup may be nil.
func NewAnomalyService(
	repo obsrepo.AnomalyRepository,
	flows obsrepo.FlowLogRepository,
	uow sharedport.PolicyUnitOfWork,
	audit AnomalyAuditRecorder,
	alerts *AlertService,
	isolator AnomalyIsolator,
	countryLookup func(netip.Addr) string,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *AnomalyService {
	return &AnomalyService{
		repo:          repo,
		flows:         flows,
		uow:           uow,
		audit:         audit,
		alerts:        alerts,
		isolator:      isolator,
		countryLookup: countryLookup,
		ids:           ids,
		clock:         clock,
	}
}

// ReadPolicy returns the current anomaly detection policy.
func (s *AnomalyService) ReadPolicy(ctx context.Context) (obsmodel.AnomalyPolicy, error) {
	return s.repo.ReadAnomalyPolicy(ctx)
}

// SavePolicy validates and persists the anomaly detection policy.
func (s *AnomalyService) SavePolicy(ctx context.Context, actorID string, policy obsmodel.AnomalyPolicy) (obsmodel.AnomalyPolicy, error) {
	if err := policy.NormalizeAndValidate(); err != nil {
		return obsmodel.AnomalyPolicy{}, err
	}
	action := fmt.Sprintf("anomaly.policy.configure enabled=%t scan=%d isolate_scan=%t isolate_travel=%t",
		policy.Enabled, policy.ScanDenyThreshold, policy.AutoIsolateOnScan, policy.AutoIsolateOnTravel)
	if err := s.uow.WithinPolicyTx(ctx, actorID, action, func(txCtx context.Context) error {
		return s.repo.SaveAnomalyPolicy(txCtx, policy)
	}); err != nil {
		return obsmodel.AnomalyPolicy{}, err
	}
	return policy, nil
}

// Query returns filtered, paginated security anomaly events.
func (s *AnomalyService) Query(ctx context.Context, filter obsmodel.AnomalyFilter) (obsmodel.AnomalyPage, error) {
	return s.repo.QueryAnomalies(ctx, filter)
}

// Resolve marks an anomaly event acknowledged/resolved/false_positive and optionally republishes clean policy to unisolate.
func (s *AnomalyService) Resolve(ctx context.Context, actorID, id, status, comment string, unisolate bool) (obsmodel.AnomalyEvent, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch status {
	case obsmodel.AnomalyStatusAcknowledged, obsmodel.AnomalyStatusResolved, obsmodel.AnomalyStatusFalsePositive:
	default:
		return obsmodel.AnomalyEvent{}, sharederr.ErrValidation.WithMessage("无效的处置状态（可选 acknowledged / resolved / false_positive）")
	}
	ev, found, err := s.repo.GetAnomaly(ctx, strings.TrimSpace(id))
	if err != nil {
		return obsmodel.AnomalyEvent{}, err
	}
	if !found {
		return obsmodel.AnomalyEvent{}, sharederr.ErrNotFound.WithMessage("未找到对应的安全异常记录")
	}
	now := s.clock.Now().UTC()
	comment = strings.TrimSpace(comment)
	if len(comment) > 512 {
		comment = comment[:512]
	}
	if err := s.repo.ResolveAnomaly(ctx, ev.ID, status, actorID, comment, now); err != nil {
		return obsmodel.AnomalyEvent{}, err
	}
	if s.audit != nil {
		_ = s.audit.RecordAudit(ctx, actorID, fmt.Sprintf("anomaly.resolve %s status=%s unisolate=%t", ev.ID, status, unisolate))
	}
	if unisolate && ev.AutoIsolated && s.isolator != nil {
		if pubErr := s.isolator.Publish(ctx); pubErr != nil {
			return obsmodel.AnomalyEvent{}, pubErr
		}
	}
	updated, _, err := s.repo.GetAnomaly(ctx, ev.ID)
	return updated, err
}

// EvaluateFlows runs scan detection immediately against recent denied flows.
func (s *AnomalyService) EvaluateFlows(ctx context.Context) error {
	return s.Evaluate(ctx, nil)
}

// Evaluate executes all enabled anomaly rules against recent denied flows and session observations.
func (s *AnomalyService) Evaluate(ctx context.Context, liveSessions []obsmodel.SessionObservation) error {
	if s == nil || s.repo == nil {
		return nil
	}
	policy, err := s.repo.ReadAnomalyPolicy(ctx)
	if err != nil || !policy.Enabled {
		return err
	}
	now := s.clock.Now().UTC()

	// Build siteDeviceIDs exclusion set so dedicated access nodes are NEVER flagged or isolated.
	siteDeviceIDs := make(map[string]bool)
	if s.flows != nil {
		if owners, err := s.flows.DeviceOwnersByTunnelIP(ctx); err == nil {
			for _, o := range owners {
				if o.IsSite && o.DeviceID != "" {
					siteDeviceIDs[o.DeviceID] = true
				}
			}
		}
	}

	var candidates []obsmodel.AnomalyCandidate

	// 1. Internal lateral/port scan rule (from recent denied flow_logs).
	if policy.ScanDenyThreshold > 0 && policy.ScanWindowMinutes > 0 {
		since := now.Add(-time.Duration(policy.ScanWindowMinutes) * time.Minute)
		if denied, err := s.repo.QueryRecentDeniedFlows(ctx, since); err == nil && len(denied) > 0 {
			candidates = append(candidates, obssvc.DetectInternalScan(policy, denied, siteDeviceIDs, now)...)
		}
	}

	// 2. Session-based rules (impossible travel + off-hours exfiltration).
	if len(liveSessions) > 0 {
		// Retain a bounded rolling window of observations for impossible-travel cross-session comparison.
		travelCutoff := now.Add(-time.Duration(policy.TravelWindowMinutes) * time.Minute)
		s.mu.Lock()
		kept := s.recentSess[:0]
		for _, prev := range s.recentSess {
			if !prev.ObservedAt.Before(travelCutoff) {
				kept = append(kept, prev)
			}
		}
		for _, cur := range liveSessions {
			if cur.IsSite || siteDeviceIDs[cur.DeviceID] {
				continue
			}
			kept = append(kept, cur)
		}
		if len(kept) > 4096 {
			kept = kept[len(kept)-4096:]
		}
		s.recentSess = kept
		windowCopy := append([]obsmodel.SessionObservation(nil), kept...)
		s.mu.Unlock()

		candidates = append(candidates, obssvc.DetectImpossibleTravel(policy, windowCopy, s.countryLookup, now)...)
		candidates = append(candidates, obssvc.DetectOffHoursExfil(policy, liveSessions, now)...)
	}

	dedupSince := now.Add(-obsmodel.AnomalyDedupWindow)
	for _, cand := range candidates {
		if siteDeviceIDs[cand.DeviceID] {
			continue
		}
		dup, err := s.repo.HasRecentAnomaly(ctx, cand.RuleKind, cand.UserID, cand.DeviceID, dedupSince)
		if err != nil || dup {
			continue
		}
		id, err := s.ids.NewHex(16)
		if err != nil {
			continue
		}
		evID := "anm-" + id[:16]
		detailBytes, _ := json.Marshal(cand.Detail)

		isolated := false
		if cand.ShouldAutoIsolate && s.isolator != nil && cand.TunnelIP != "" {
			if ip, parseErr := netip.ParseAddr(cand.TunnelIP); parseErr == nil && ip.Is4() {
				if isoErr := s.isolator.IsolateDevices(ctx, []netip.Addr{ip}); isoErr == nil {
					isolated = true
				} else {
					log.Printf("anomaly auto-isolate %s failed: %v", cand.TunnelIP, isoErr)
				}
			}
		}

		ev := obsmodel.AnomalyEvent{
			ID:           evID,
			GatewayID:    "default",
			RuleKind:     cand.RuleKind,
			Severity:     cand.Severity,
			UserID:       cand.UserID,
			Username:     cand.Username,
			DeviceID:     cand.DeviceID,
			DeviceName:   cand.DeviceName,
			TunnelIP:     cand.TunnelIP,
			Summary:      cand.Summary,
			DetailJSON:   string(detailBytes),
			AutoIsolated: isolated,
			Status:       obsmodel.AnomalyStatusOpen,
			DetectedAt:   now,
		}
		if err := s.repo.InsertAnomaly(ctx, ev); err != nil {
			log.Printf("insert anomaly event: %v", err)
			continue
		}
		if s.audit != nil {
			_ = s.audit.RecordAudit(ctx, "system", fmt.Sprintf("anomaly.detected %s rule=%s user=%s isolated=%t",
				ev.ID, ev.RuleKind, ev.Username, isolated))
		}
		if s.alerts != nil {
			title := fmt.Sprintf("检测到安全异常 [%s]: %s", ev.RuleKind, ev.Username)
			body := ev.Summary
			if isolated {
				body += "（已自动触发设备隔离）"
			}
			s.alerts.NotifySecurityAnomaly(ctx, ev.RuleKind, ev.UserID, ev.DeviceID, title, body)
		}
	}
	return nil
}

// RunLoopWith periodically samples live sessions from telemetry and evaluates anomaly rules until ctx is done.
func (s *AnomalyService) RunLoopWith(ctx context.Context, telemetry LiveTelemetrySource) {
	if s == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		var obs []obsmodel.SessionObservation
		if telemetry != nil {
			if sample, err := telemetry.Collect(reqCtx); err == nil {
				obs = observationsFromTelemetry(sample, s.clock.Now().UTC())
			}
		}
		if err := s.Evaluate(reqCtx, obs); err != nil && ctx.Err() == nil {
			log.Printf("anomaly evaluate: %v", err)
		}
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func observationsFromTelemetry(sample TelemetryInput, now time.Time) []obsmodel.SessionObservation {
	var out []obsmodel.SessionObservation
	for _, s := range sample.OpenVPNLive {
		owner := sample.DevicesByID[s.CommonName]
		if owner.IsSite || owner.UserID == "" {
			continue
		}
		out = append(out, obsmodel.SessionObservation{
			UserID:     owner.UserID,
			Username:   owner.Username,
			DeviceID:   s.CommonName,
			DeviceName: owner.DeviceName,
			TunnelIP:   s.TunnelIP,
			RemoteIP:   parseRemoteIP(s.RemoteAddress),
			IsSite:     owner.IsSite,
			BytesTotal: s.BytesReceived + s.BytesSent,
			ObservedAt: now,
		})
	}
	for _, p := range sample.WireGuardLive {
		owner := sample.DevicesByID[p.DeviceID]
		if owner.IsSite || owner.UserID == "" || p.LastHandshake.IsZero() || now.Sub(p.LastHandshake) > 3*time.Minute {
			continue
		}
		out = append(out, obsmodel.SessionObservation{
			UserID:     owner.UserID,
			Username:   owner.Username,
			DeviceID:   p.DeviceID,
			DeviceName: owner.DeviceName,
			TunnelIP:   owner.TunnelIP,
			RemoteIP:   parseRemoteIP(p.Endpoint),
			IsSite:     owner.IsSite,
			BytesTotal: p.ReceiveBytes + p.TransmitBytes,
			ObservedAt: now,
		})
	}
	return out
}

func parseRemoteIP(raw string) netip.Addr {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	ip, err := netip.ParseAddr(strings.Trim(raw, "[]"))
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}
