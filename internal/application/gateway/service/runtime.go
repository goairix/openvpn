package service

import (
	"context"
	stderrors "errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// ReconcileAlertEmitter emits health transition and server certificate expiry alerts during Reconcile.
type ReconcileAlertEmitter interface {
	NotifyGatewayUnhealthy(ctx context.Context, detail string)
	NotifyServerCertExpiring(ctx context.Context, days int, expiry string)
}

// ReconcileCollaborators groups optional periodic maintenance collaborators invoked by Reconcile.
type ReconcileCollaborators struct {
	MutationMu               *sync.Mutex
	PurgeExpiredSessions     func(context.Context)
	PurgeExpiredChallenges   func(context.Context)
	HasSourceConditionGrants func(context.Context) (bool, error)
	UpdateDeviceEndpoints    func(map[string]netip.Addr)
	SyncOpenVPNConfig        func(context.Context) error
	ExpireGrants             func(context.Context, time.Time) (int, error)
	ExpirePendingRequests    func(context.Context, time.Time) (int, error)
	ProcessReviewSchedule    func(context.Context, time.Time) (int, error)
	ReconcileSiteHA          func(context.Context, map[string]bool) (bool, error)
	ProbeRemoteGateways      func(context.Context)
	SyncDynamicPolicy        func(context.Context) (bool, uint64, error)
	RevokeDevice             func(ctx context.Context, deviceID, actorID string) error
	Alerts                   ReconcileAlertEmitter
}

// RuntimeService handles live session/peer queries, site status views, session disconnect, diagnostics, and reconciliation.
type RuntimeService struct {
	runtime     gwport.RuntimeQueryPort
	repo        gwport.RuntimeReadRepository
	coordinator *PublishCoordinator
	reconcile   ReconcileCollaborators

	healthMu         sync.Mutex
	gatewayUnhealthy bool
}

// NewRuntimeService constructs a RuntimeService.
func NewRuntimeService(
	runtime gwport.RuntimeQueryPort,
	repo gwport.RuntimeReadRepository,
	coordinator *PublishCoordinator,
	reconcile ReconcileCollaborators,
) *RuntimeService {
	return &RuntimeService{
		runtime:     runtime,
		repo:        repo,
		coordinator: coordinator,
		reconcile:   reconcile,
	}
}

// LiveSessions queries active OpenVPN sessions enriched with user and site ownership.
func (s *RuntimeService) LiveSessions(ctx context.Context) (gwmodel.OpenVPNSessionsStatus, error) {
	now := time.Now().UTC()
	if s.runtime == nil || !s.runtime.HasSessions() {
		return gwmodel.OpenVPNSessionsStatus{Available: false, ObservedAt: now}, nil
	}
	live, err := s.runtime.Sessions(ctx)
	if err != nil {
		return gwmodel.OpenVPNSessionsStatus{Available: false, ObservedAt: now}, nil
	}
	snap, err := s.repo.ReadDeviceOwnerSnapshot(ctx)
	if err != nil {
		return gwmodel.OpenVPNSessionsStatus{}, err
	}
	owners := make(map[string]gwport.UserSummary, len(snap.Devices))
	for _, d := range snap.Devices {
		if u, ok := snap.Users[d.UserID]; ok {
			owners[d.ID] = u
		}
	}
	rows := make([]gwmodel.OpenVPNSessionRow, 0, len(live))
	online := make(map[string]bool)
	for _, sess := range live {
		user, known := owners[sess.CommonName]
		if known {
			online[user.ID] = true
		}
		item := gwmodel.OpenVPNSessionRow{
			OpenVPNSession: sess,
			UserID:         user.ID,
			Username:       user.Username,
			DisplayName:    user.DisplayName,
		}
		for _, d := range snap.Devices {
			if d.ID == sess.CommonName {
				if d.SiteID != "" {
					item.SiteID = d.SiteID
					item.DisplayName = "节点：" + snap.Sites[d.SiteID].Name
				} else {
					item.DeviceName = displayDeviceName(d.Name)
				}
				break
			}
		}
		rows = append(rows, item)
	}
	return gwmodel.OpenVPNSessionsStatus{
		Available:   true,
		ObservedAt:  now,
		Sessions:    rows,
		OnlineUsers: len(online),
	}, nil
}

// WireGuardPeers queries WireGuard peer observations enriched with user and site metadata.
func (s *RuntimeService) WireGuardPeers(ctx context.Context) (gwmodel.WireGuardPeersStatus, error) {
	snap, err := s.repo.ReadDeviceOwnerSnapshot(ctx)
	if err != nil {
		return gwmodel.WireGuardPeersStatus{}, err
	}
	rows := []gwmodel.WireGuardPeerRow{}
	available := false
	if s.runtime != nil && s.runtime.HasWireGuardPeers() {
		peers, pErr := s.runtime.WireGuardPeers(ctx)
		available = pErr == nil
		if available {
			for _, p := range peers {
				for _, d := range snap.Devices {
					if d.ID != p.DeviceID || d.Protocol != valueobject.ProtocolWireGuard || d.Revoked {
						continue
					}
					u := snap.Users[d.UserID]
					name := u.DisplayName
					if name == "" {
						name = u.Username
					}
					devName := displayDeviceName(d.Name)
					if d.SiteID != "" {
						name = snap.Sites[d.SiteID].Name
						devName = ""
					}
					rows = append(rows, gwmodel.WireGuardPeerRow{
						WireGuardPeer: p,
						Name:          name,
						Username:      u.Username,
						SiteID:        d.SiteID,
						TunnelIP:      d.TunnelIP.String(),
						DeviceName:    devName,
					})
				}
			}
		}
	}
	return gwmodel.WireGuardPeersStatus{
		Available: available,
		Peers:     rows,
	}, nil
}

// SitesStatus returns all visible dedicated sites with their credential state and live tunnel status.
func (s *RuntimeService) SitesStatus(ctx context.Context) (gwmodel.SitesStatus, error) {
	snap, err := s.repo.ReadDeviceOwnerSnapshot(ctx)
	if err != nil {
		return gwmodel.SitesStatus{}, err
	}
	online := map[string]bool{}
	available := false
	if s.runtime != nil && s.runtime.HasSessions() {
		if live, sErr := s.runtime.Sessions(ctx); sErr == nil {
			available = true
			for _, sess := range live {
				online[sess.CommonName] = true
			}
		}
	}
	wgAvailable := false
	wgPeers := map[string]gwmodel.WireGuardPeer{}
	if s.runtime != nil && s.runtime.HasWireGuardPeers() {
		if peers, pErr := s.runtime.WireGuardPeers(ctx); pErr == nil {
			wgAvailable = true
			for _, p := range peers {
				wgPeers[p.DeviceID] = p
			}
		}
	}

	rows := []gwmodel.SiteStatusRow{}
	now := time.Now().UTC()
	for _, site := range snap.Sites {
		if site.Deleted && site.MappingPort == 0 && !site.TunnelAddress.IsValid() &&
			!slices.ContainsFunc(snap.Devices, func(d gwport.DeviceSummary) bool { return d.SiteID == site.ID && !d.Revoked }) {
			continue
		}
		item := gwmodel.SiteStatusRow{
			ID:              site.ID,
			Name:            site.Name,
			DeploymentID:    site.DeploymentID,
			Protocol:        site.Protocol,
			AccessMode:      site.AccessMode,
			Prefixes:        site.Prefixes,
			Mappings:        site.Mappings,
			MappingPort:     site.MappingPort,
			TunnelAddress:   site.TunnelAddress,
			HAGroupID:       site.HAGroupID,
			HAPriority:      site.HAPriority,
			Enabled:         site.Enabled,
			Deleted:         site.Deleted,
			CredentialState: "待签发",
			Available:       available,
		}
		if site.Protocol == valueobject.ProtocolWireGuard {
			item.Available = wgAvailable
		}
		for _, d := range snap.Devices {
			if d.SiteID == site.ID && d.Revoked {
				item.CredentialState = "已吊销"
			}
		}
		for _, d := range snap.Devices {
			if d.SiteID != site.ID || d.Revoked {
				continue
			}
			item.TunnelIP = d.TunnelIP.String()
			if d.Protocol == valueobject.ProtocolWireGuard {
				p := wgPeers[d.ID]
				item.LastHandshake = p.LastHandshake
				item.ReceiveBytes = p.ReceiveBytes
				item.TransmitBytes = p.TransmitBytes
				item.Online = !p.LastHandshake.IsZero() && now.Sub(p.LastHandshake) <= 3*time.Minute
			} else {
				item.Online = online[d.ID]
			}
			item.CredentialState = "有效"
			if d.Pending {
				item.CredentialState = "待发布"
			} else if !d.Enabled {
				item.CredentialState = "待吊销"
			}
		}
		rows = append(rows, item)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return gwmodel.SitesStatus{
		Sites:        rows,
		Available:    available,
		MappingPorts: snap.MappingPorts,
	}, nil
}

// DisconnectSession audits intent, disconnects the targeted OpenVPN client, and audits the outcome.
func (s *RuntimeService) DisconnectSession(ctx context.Context, actorID string, target gwmodel.SessionTarget) error {
	if err := target.Validate(); err != nil {
		return sharederr.ErrValidation.WithMessageWrap(err.Error(), err)
	}
	if s.runtime == nil || !s.runtime.HasDisconnect() {
		return sharederr.ErrUnavailable.WithMessage("网关不支持主动断开会话")
	}
	detail := fmt.Sprintf(" client=%s certificate=%q remote=%q connected=%s",
		target.ClientID, target.CommonName, target.RemoteAddress, target.ConnectedAt.Format(time.RFC3339Nano))
	if err := s.repo.RecordAudit(ctx, actorID, "session.disconnect.requested"+detail); err != nil {
		return err
	}
	opCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 7*time.Second)
	err := s.runtime.Disconnect(opCtx, target)
	stop()

	outcome := "session.disconnect.succeeded"
	if err != nil {
		outcome = "session.disconnect.unconfirmed"
	}
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if auditErr := s.repo.RecordAudit(auditCtx, actorID, outcome+detail); auditErr != nil {
		return sharederr.ErrInternal.WithMessageWrap("断开请求已处理，但结果审计写入失败，请刷新会话状态: "+auditErr.Error(), auditErr)
	}
	if err != nil {
		return sharederr.ErrConflict.WithMessageWrap(err.Error(), err)
	}
	return nil
}

// Diagnostics returns live gateway diagnostics.
func (s *RuntimeService) Diagnostics(ctx context.Context) (gwmodel.GatewayDiagnostics, error) {
	if s.runtime == nil || !s.runtime.HasDiagnostics() {
		return gwmodel.GatewayDiagnostics{}, sharederr.ErrUnavailable.WithMessage("网关诊断暂不可用")
	}
	diag, err := s.runtime.Diagnostics(ctx)
	if err != nil {
		return gwmodel.GatewayDiagnostics{}, sharederr.ErrUnavailable.WithMessageWrap("无法读取网关运行态诊断", err)
	}
	return diag, nil
}

// Reconcile restores pending policy, expires grants, purges sessions/challenges, and completes interrupted revocations.
func (s *RuntimeService) Reconcile(ctx context.Context) error {
	if s.reconcile.PurgeExpiredSessions != nil {
		s.reconcile.PurgeExpiredSessions(ctx)
	}
	if s.reconcile.PurgeExpiredChallenges != nil {
		s.reconcile.PurgeExpiredChallenges(ctx)
	}
	// Collect live device public endpoints OUTSIDE MutationMu so slow gateway RPC never blocks admin writes.
	if s.reconcile.HasSourceConditionGrants != nil && s.reconcile.UpdateDeviceEndpoints != nil {
		if needed, checkErr := s.reconcile.HasSourceConditionGrants(ctx); checkErr == nil && needed {
			s.reconcile.UpdateDeviceEndpoints(s.collectDeviceEndpoints(ctx))
		}
	}
	if s.reconcile.MutationMu != nil {
		s.reconcile.MutationMu.Lock()
		defer s.reconcile.MutationMu.Unlock()
	}
	snap, err := s.repo.ReadDeviceOwnerSnapshot(ctx)
	if err != nil {
		return err
	}
	var failures []error
	if s.reconcile.SyncOpenVPNConfig != nil {
		if err := s.reconcile.SyncOpenVPNConfig(ctx); err != nil {
			failures = append(failures, err)
		}
	}
	if s.reconcile.ExpireGrants != nil {
		if _, err := s.reconcile.ExpireGrants(ctx, time.Now().UTC()); err != nil {
			failures = append(failures, fmt.Errorf("expire grants: %w", err))
		}
	}
	if s.reconcile.ExpirePendingRequests != nil {
		if _, err := s.reconcile.ExpirePendingRequests(ctx, time.Now().UTC()); err != nil {
			failures = append(failures, fmt.Errorf("expire access requests: %w", err))
		}
	}
	if s.reconcile.ProcessReviewSchedule != nil {
		if _, err := s.reconcile.ProcessReviewSchedule(ctx, time.Now().UTC()); err != nil {
			failures = append(failures, fmt.Errorf("process review schedule: %w", err))
		}
	}
	if s.reconcile.SyncDynamicPolicy != nil {
		if _, _, err := s.reconcile.SyncDynamicPolicy(ctx); err != nil {
			failures = append(failures, fmt.Errorf("sync dynamic policy: %w", err))
		}
	}
	if s.coordinator != nil {
		result := s.coordinator.PublishLatest(ctx)
		if result.State != "applied" {
			s.observeGatewayHealth(ctx, false, fmt.Sprintf("策略版本 %d 状态=%s：%v", result.DesiredVersion, result.State, result.Err))
			failures = append(failures, result.Err)
			return stderrors.Join(failures...)
		}
		s.observeGatewayHealth(ctx, true, "")
	}
	if s.runtime != nil && s.runtime.HasDiagnostics() {
		if diag, diagErr := s.runtime.Diagnostics(ctx); diagErr == nil {
			if diag.OpenVPN.Configured && diag.OpenVPN.ServerCertExpiry != "" && diag.OpenVPN.ServerCertDays <= 30 && s.reconcile.Alerts != nil {
				s.reconcile.Alerts.NotifyServerCertExpiring(ctx, diag.OpenVPN.ServerCertDays, diag.OpenVPN.ServerCertExpiry)
			}
		}
	}
	if s.reconcile.ReconcileSiteHA != nil {
		hasHA := false
		for _, site := range snap.Sites {
			if !site.Deleted && site.Enabled && site.HAGroupID != "" {
				hasHA = true
				break
			}
		}
		if hasHA {
			healthySites := s.collectSiteHealth(ctx, snap)
			if _, haErr := s.reconcile.ReconcileSiteHA(ctx, healthySites); haErr != nil {
				failures = append(failures, fmt.Errorf("reconcile site HA: %w", haErr))
			}
		}
	}
	if s.reconcile.ProbeRemoteGateways != nil {
		s.reconcile.ProbeRemoteGateways(ctx)
	}
	if s.reconcile.RevokeDevice != nil {
		now := time.Now().UTC()
		for _, device := range snap.Devices {
			if device.Enabled || device.Revoked {
				continue
			}
			stalePending := device.Pending && device.AccountProfile && device.SiteID == "" && !device.CreatedAt.IsZero() && now.Sub(device.CreatedAt) > 15*time.Minute
			expiredDelivery := device.Pending && !device.AccountProfile && device.SiteID == "" && !now.Before(device.DeliveryUntil)
			if !device.Pending || stalePending || expiredDelivery {
				if err := s.reconcile.RevokeDevice(ctx, device.ID, "system"); err != nil {
					failures = append(failures, fmt.Errorf("revoke %s: %w", device.ID, err))
				}
			}
		}
	}
	return stderrors.Join(failures...)
}

func (s *RuntimeService) observeGatewayHealth(ctx context.Context, healthy bool, detail string) {
	s.healthMu.Lock()
	prevUnhealthy := s.gatewayUnhealthy
	s.gatewayUnhealthy = !healthy
	s.healthMu.Unlock()
	if !healthy && !prevUnhealthy && s.reconcile.Alerts != nil {
		s.reconcile.Alerts.NotifyGatewayUnhealthy(ctx, detail)
	}
}

func (s *RuntimeService) collectSiteHealth(ctx context.Context, snap gwport.DeviceOwnerSnapshot) map[string]bool {
	healthy := make(map[string]bool)
	if s.runtime == nil {
		return healthy
	}
	deviceSite := make(map[string]string)
	for _, d := range snap.Devices {
		if d.SiteID != "" && d.Enabled && !d.Pending && !d.Revoked {
			deviceSite[d.ID] = d.SiteID
		}
	}
	if s.runtime.HasSessions() {
		if live, err := s.runtime.Sessions(ctx); err == nil {
			for _, sess := range live {
				if sid := deviceSite[sess.CommonName]; sid != "" {
					healthy[sid] = true
				}
			}
		}
	}
	if s.runtime.HasWireGuardPeers() {
		now := time.Now().UTC()
		if peers, err := s.runtime.WireGuardPeers(ctx); err == nil {
			for _, peer := range peers {
				if peer.LastHandshake.IsZero() || now.Sub(peer.LastHandshake) > 180*time.Second {
					continue
				}
				if sid := deviceSite[peer.DeviceID]; sid != "" {
					healthy[sid] = true
				}
			}
		}
	}
	return healthy
}

func (s *RuntimeService) collectDeviceEndpoints(ctx context.Context) map[string]netip.Addr {
	endpoints := make(map[string]netip.Addr)
	if s.runtime == nil {
		return endpoints
	}
	if s.runtime.HasSessions() {
		if live, err := s.runtime.Sessions(ctx); err == nil {
			for _, sess := range live {
				if ip := parseEndpointIP(sess.RemoteAddress); ip.IsValid() {
					endpoints[sess.CommonName] = ip
				}
			}
		}
	}
	if s.runtime.HasWireGuardPeers() {
		now := time.Now().UTC()
		if peers, err := s.runtime.WireGuardPeers(ctx); err == nil {
			for _, peer := range peers {
				if peer.LastHandshake.IsZero() || now.Sub(peer.LastHandshake) > 180*time.Second {
					continue
				}
				if ip := parseEndpointIP(peer.Endpoint); ip.IsValid() {
					endpoints[peer.DeviceID] = ip
				}
			}
		}
	}
	return endpoints
}

func parseEndpointIP(raw string) netip.Addr {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Addr{}
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().Unmap()
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		if ip, ipErr := netip.ParseAddr(host); ipErr == nil {
			return ip.Unmap()
		}
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap()
	}
	return netip.Addr{}
}

func displayDeviceName(name string) string {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		return trimmed
	}
	return "默认设备"
}
