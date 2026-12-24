// Package service orchestrates serialized gateway policy publication, failure isolation, and status readback.
package service

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	gwerr "github.com/goairix/openvpn/internal/domain/gateway/errors"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
)

// PublishMetricsRecorder records policy publish outcome counts and latency.
type PublishMetricsRecorder interface {
	RecordPublish(applied bool, dur time.Duration)
}

// PublishAlertEmitter emits operational alerts when devices are isolated or policy publish fails.
type PublishAlertEmitter interface {
	NotifyDevicesIsolated(ctx context.Context, desiredVersion uint64, isolatedCount int)
	NotifyPolicyPublishFailed(ctx context.Context, desiredVersion uint64, state string, err error)
}

// ClusterPublishProvider supplies registered multi-gateway targets and persists per-gateway receipts.
type ClusterPublishProvider interface {
	ActiveTargets(ctx context.Context) ([]GatewayTarget, error)
	RecordPublishState(ctx context.Context, st gwmodel.GatewayPublishState) error
	ListPublishStates(ctx context.Context) ([]gwmodel.GatewayPublishState, error)
	TransportFor(ctx context.Context, gw gwmodel.GatewayNode) (gwport.GatewayTransport, error)
}

// PublishCoordinator is the single serialized owner of gateway policy publication, isolation,
// last publish result cache, metrics reporting, and failure alerting.
type PublishCoordinator struct {
	repo      gwrepo.PolicySnapshotRepository
	transport gwport.GatewayTransport
	planner   *gwsvc.RevocationPlanner
	metrics   PublishMetricsRecorder
	alerts    PublishAlertEmitter
	cluster   ClusterPublishProvider

	publishMu sync.Mutex
	stateMu   sync.Mutex
	last      gwmodel.PublishResult
}

// NewPublishCoordinator constructs a PublishCoordinator. metrics and alerts may be nil.
func NewPublishCoordinator(
	repo gwrepo.PolicySnapshotRepository,
	transport gwport.GatewayTransport,
	planner *gwsvc.RevocationPlanner,
	metrics PublishMetricsRecorder,
	alerts PublishAlertEmitter,
) *PublishCoordinator {
	if planner == nil {
		planner = gwsvc.NewRevocationPlanner()
	}
	return &PublishCoordinator{
		repo:      repo,
		transport: transport,
		planner:   planner,
		metrics:   metrics,
		alerts:    alerts,
	}
}

// PublishLatest atomically applies the latest desired policy or isolates devices losing access on failure.
func (c *PublishCoordinator) PublishLatest(ctx context.Context) gwmodel.PublishResult {
	start := time.Now()
	result := c.publishLocked(ctx)
	if c.metrics != nil {
		c.metrics.RecordPublish(result.State == "applied", time.Since(start))
	}
	c.stateMu.Lock()
	c.last = result
	c.stateMu.Unlock()

	if c.alerts != nil {
		if len(result.Active.Isolated) > 0 {
			c.alerts.NotifyDevicesIsolated(ctx, result.DesiredVersion, len(result.Active.Isolated))
		}
		if result.State != "applied" {
			c.alerts.NotifyPolicyPublishFailed(ctx, result.DesiredVersion, result.State, result.Err)
		}
	}
	return result
}

// Publish applies the latest policy and returns a structured domain error when not confirmed as "applied".
func (c *PublishCoordinator) Publish(ctx context.Context) error {
	res := c.PublishLatest(ctx)
	if res.State != "applied" {
		return gwerr.ErrPublishFailed.WithMessageWrap(
			fmt.Sprintf("策略版本 %d %s: %v", res.DesiredVersion, res.State, res.Err),
			res.Err,
		)
	}
	return nil
}

// Status reads the live gateway policy receipt.
func (c *PublishCoordinator) Status(ctx context.Context) (gwmodel.PolicyStatus, error) {
	return c.transport.ReadPolicy(ctx)
}

// ReadIsolated implements GatewayIsolationReader for policy simulation.
func (c *PublishCoordinator) ReadIsolated(ctx context.Context) ([]netip.Addr, error) {
	status, err := c.transport.ReadPolicy(ctx)
	if err != nil {
		return nil, err
	}
	return status.Isolated, nil
}

// IsolateDevices adds one or more user device tunnel IPs to the gateway's active @isolated nftables set.
func (c *PublishCoordinator) IsolateDevices(ctx context.Context, ips []netip.Addr) error {
	valid := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.Is4() {
			valid = append(valid, ip)
		}
	}
	if len(valid) == 0 {
		return nil
	}
	c.publishMu.Lock()
	defer c.publishMu.Unlock()
	active, err := c.transport.ReadPolicy(ctx)
	if err != nil {
		return err
	}
	if active.Version == 0 {
		return nil
	}
	status, err := c.transport.Isolate(ctx, active.Version, valid)
	if err != nil {
		return err
	}
	if c.alerts != nil && len(status.Isolated) > 0 {
		c.alerts.NotifyDevicesIsolated(ctx, active.Version, len(status.Isolated))
	}
	return nil
}

// SetClusterProvider attaches optional multi-gateway fan-out support while keeping single-gateway default behavior.
func (c *PublishCoordinator) SetClusterProvider(cluster ClusterPublishProvider) {
	c.publishMu.Lock()
	c.cluster = cluster
	c.publishMu.Unlock()
}

// PublishToGateway retries policy publication against a single gateway node and records its receipt.
func (c *PublishCoordinator) PublishToGateway(ctx context.Context, gatewayID string, transport gwport.GatewayTransport) gwmodel.PublishResult {
	c.publishMu.Lock()
	defer c.publishMu.Unlock()
	desired, err := c.repo.Latest(ctx)
	if err != nil {
		return gwmodel.PublishResult{State: "failed", Err: err}
	}
	digest, err := transport.SnapshotDigest(desired)
	if err != nil {
		return gwmodel.PublishResult{State: "failed", DesiredVersion: desired.Version, Err: err}
	}
	res := c.applyToTransport(ctx, desired, digest, transport)
	if c.cluster != nil {
		errMsg := ""
		if res.Err != nil {
			errMsg = res.Err.Error()
		}
		_ = c.cluster.RecordPublishState(ctx, gwmodel.GatewayPublishState{
			GatewayID:      gatewayID,
			DesiredVersion: desired.Version,
			AppliedVersion: res.Active.Version,
			AppliedDigest:  res.Active.Digest,
			State:          res.State,
			IsolatedCount:  len(res.Active.Isolated),
			LastError:      errMsg,
			UpdatedAt:      time.Now().UTC(),
		})
	}
	return res
}

// LastResult returns the most recently observed publish result.
func (c *PublishCoordinator) LastResult() gwmodel.PublishResult {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.last
}

// PolicyOverview computes the /api/state "Policy" payload using live gateway status and desired snapshot.
func (c *PublishCoordinator) PolicyOverview(ctx context.Context, superAdmin bool) (map[string]any, error) {
	desired, err := c.repo.Latest(ctx)
	if err != nil {
		return nil, err
	}
	last := c.LastResult()
	active, activeErr := c.transport.ReadPolicy(ctx)
	if activeErr == nil {
		last.Active = active
		digest, _ := c.transport.SnapshotDigest(desired)
		if desired.Version == active.Version && digest == active.Digest && !active.Blocked &&
			!active.ConfigPaused && len(active.Isolated) == 0 && c.planner.RuntimeConfirmed(desired, active) {
			last.State = "applied"
			last.Err = nil
		} else if last.State == "" || last.DesiredVersion != desired.Version || last.State == "applied" {
			last.State = "pending"
			last.Err = nil
		}
	} else {
		last.Active = gwmodel.PolicyStatus{}
		last.State = "unavailable"
		last.Err = activeErr
	}
	last.DesiredVersion = desired.Version
	message := ""
	if last.Err != nil {
		message = last.Err.Error()
	}
	if last.Active.ConfigPaused {
		last.State = "config-paused"
		message = "VPN 转发已暂停。请检查网关运行状态并重试发布。"
	}
	var activeView any = map[string]any{"Version": last.Active.Version}
	if superAdmin {
		activeView = last.Active
	}
	out := map[string]any{
		"State":          last.State,
		"Active":         activeView,
		"DesiredVersion": last.DesiredVersion,
		"Error":          message,
	}
	if superAdmin && c.cluster != nil {
		if gwStates, gwErr := c.cluster.ListPublishStates(ctx); gwErr == nil && len(gwStates) > 0 {
			out["Gateways"] = gwStates
		}
	}
	return out, nil
}

func (c *PublishCoordinator) publishLocked(ctx context.Context) gwmodel.PublishResult {
	c.publishMu.Lock()
	defer c.publishMu.Unlock()

	desired, err := c.repo.Latest(ctx)
	if err != nil {
		return gwmodel.PublishResult{State: "failed", Err: err}
	}
	digest, err := c.transport.SnapshotDigest(desired)
	if err != nil {
		return gwmodel.PublishResult{State: "failed", DesiredVersion: desired.Version, Err: err}
	}

	var targets []GatewayTarget
	if c.cluster != nil {
		if t, tErr := c.cluster.ActiveTargets(ctx); tErr == nil && len(t) > 0 {
			targets = t
		}
	}
	if len(targets) <= 1 {
		res := c.applyToTransport(ctx, desired, digest, c.transport)
		if res.State == "applied" {
			_, _ = c.repo.Prune(ctx, 100, res.Active.Version)
		}
		if c.cluster != nil {
			errMsg := ""
			if res.Err != nil {
				errMsg = res.Err.Error()
			}
			_ = c.cluster.RecordPublishState(ctx, gwmodel.GatewayPublishState{
				GatewayID:      gwmodel.DefaultGatewayID,
				DesiredVersion: desired.Version,
				AppliedVersion: res.Active.Version,
				AppliedDigest:  res.Active.Digest,
				State:          res.State,
				IsolatedCount:  len(res.Active.Isolated),
				LastError:      errMsg,
				UpdatedAt:      time.Now().UTC(),
			})
		}
		return res
	}

	// Multi-gateway bounded concurrent fan-out (max 8 parallel RPCs).
	type targetOutcome struct {
		gwID string
		res  gwmodel.PublishResult
	}
	outcomes := make([]targetOutcome, len(targets))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func(idx int, tgt GatewayTarget) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			var res gwmodel.PublishResult
			if tgt.Err != nil || tgt.Transport == nil {
				res = gwmodel.PublishResult{
					State:          "unavailable",
					DesiredVersion: desired.Version,
					Err:            tgt.Err,
				}
			} else {
				res = c.applyToTransport(ctx, desired, digest, tgt.Transport)
			}
			outcomes[idx] = targetOutcome{gwID: tgt.Node.ID, res: res}
			errMsg := ""
			if res.Err != nil {
				errMsg = res.Err.Error()
			}
			_ = c.cluster.RecordPublishState(ctx, gwmodel.GatewayPublishState{
				GatewayID:      tgt.Node.ID,
				DesiredVersion: desired.Version,
				AppliedVersion: res.Active.Version,
				AppliedDigest:  res.Active.Digest,
				State:          res.State,
				IsolatedCount:  len(res.Active.Isolated),
				LastError:      errMsg,
				UpdatedAt:      time.Now().UTC(),
			})
		}(i, t)
	}
	wg.Wait()

	agg := gwmodel.PublishResult{State: "applied", DesiredVersion: desired.Version}
	var minApplied uint64 = desired.Version
	var errs []string
	anyApplied := false
	anyIsolated := false
	for _, o := range outcomes {
		if o.gwID == gwmodel.DefaultGatewayID {
			agg.Active = o.res.Active
		}
		if o.res.State == "applied" {
			anyApplied = true
			if o.res.Active.Version < minApplied {
				minApplied = o.res.Active.Version
			}
			continue
		}
		if o.res.State == "isolated" {
			anyIsolated = true
		}
		errs = append(errs, fmt.Sprintf("%s(%s: %v)", o.gwID, o.res.State, o.res.Err))
	}
	if len(errs) == 0 {
		_, _ = c.repo.Prune(ctx, 100, minApplied)
		return agg
	}
	if anyIsolated {
		agg.State = "isolated"
	} else if anyApplied {
		agg.State = "degraded"
	} else {
		agg.State = "failed"
	}
	agg.Err = fmt.Errorf("部分网关发布未确认: %s", strings.Join(errs, "; "))
	return agg
}

func (c *PublishCoordinator) applyToTransport(
	ctx context.Context,
	desired accessmodel.PolicySnapshot,
	digest string,
	transport gwport.GatewayTransport,
) gwmodel.PublishResult {
	result := gwmodel.PublishResult{State: "failed", DesiredVersion: desired.Version}
	active, applyErr := transport.ApplyPolicy(ctx, desired)
	if applyErr != nil {
		recovery, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		ctx = recovery
		var err error
		active, err = transport.ReadPolicy(ctx)
		if err != nil {
			result.State = "revocation-failed"
			result.Err = fmt.Errorf("apply policy: %v; read gateway: %w", applyErr, err)
			return result
		}
	}
	result.Active = active
	if active.Version == desired.Version && active.Digest == digest && !active.Blocked &&
		!active.ConfigPaused && len(active.Isolated) == 0 && c.planner.RuntimeConfirmed(desired, active) {
		result.State = "applied"
		return result
	}

	result.Err = fmt.Errorf("policy %d not confirmed: %v", desired.Version, applyErr)
	previous, err := c.repo.ByVersion(ctx, active.Version)
	if err != nil {
		result.State = "revocation-failed"
		result.Err = fmt.Errorf("read active policy: %w", err)
		return result
	}
	previousDigest, err := transport.SnapshotDigest(previous)
	if err != nil || previousDigest != active.Digest {
		result.State = "revocation-failed"
		return result
	}
	ips := c.planner.DevicesLosingAccess(previous, desired)
	if len(ips) == 0 {
		return result
	}
	result.Active, err = transport.Isolate(ctx, active.Version, ips)
	if err != nil {
		result.State = "revocation-failed"
		result.Err = fmt.Errorf("isolate affected devices: %w", err)
		return result
	}
	result.State = "isolated"
	return result
}
