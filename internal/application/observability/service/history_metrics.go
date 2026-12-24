package service

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/application/observability/dto/command"
	"github.com/goairix/openvpn/internal/application/observability/dto/response"
	obserr "github.com/goairix/openvpn/internal/domain/observability/errors"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	obsrepo "github.com/goairix/openvpn/internal/domain/observability/repository"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

const (
	// ObservabilitySampleInterval is the default polling cadence for session history and Prometheus gauges.
	ObservabilitySampleInterval = 30 * time.Second
	wireGuardActiveWindow       = 180 * time.Second
)

// DeviceOwnerInfo maps a user device ID to its display metadata for session history rows.
type DeviceOwnerInfo struct {
	DeviceID   string
	UserID     string
	Username   string
	DeviceName string
	Protocol   valueobject.VPNProtocol
	TunnelIP   string
	IsSite     bool
}

// LiveOpenVPNSession is a transport-neutral snapshot of one live OpenVPN connection.
type LiveOpenVPNSession struct {
	CommonName    string
	ClientID      string
	TunnelIP      string
	RemoteAddress string
	ConnectedAt   time.Time
	BytesReceived uint64
	BytesSent     uint64
}

// LiveWireGuardPeer is a transport-neutral snapshot of one WireGuard peer status.
type LiveWireGuardPeer struct {
	DeviceID      string
	Endpoint      string
	LastHandshake time.Time
	ReceiveBytes  uint64
	TransmitBytes uint64
}

// TelemetryInput carries one sampling cycle's state and live gateway counters.
type TelemetryInput struct {
	UsersEnabled               int
	UsersDisabled              int
	DevicesOpenVPNActive       int
	DevicesOpenVPNRevoked      int
	DevicesWireGuardActive     int
	DevicesWireGuardRevoked    int
	DevicesByID                map[string]DeviceOwnerInfo
	OpenVPNLiveOK              bool
	OpenVPNLive                []LiveOpenVPNSession
	WireGuardLiveOK            bool
	WireGuardLive              []LiveWireGuardPeer
	PolicyDesiredVersion       uint64
	PolicyActiveVersion        uint64
	PolicyApplied              bool
	IsolatedDevices            int
	GatewayHealthy             bool
	HasServerCertExpiry        bool
	ServerCertExpirySeconds    float64
	DirectoryLastSyncSuccess   bool
	DirectoryLastSyncTimestamp float64
}

// LiveTelemetrySource is the minimal consumer-defined port supplying live telemetry inputs per sample.
type LiveTelemetrySource interface {
	Collect(ctx context.Context) (TelemetryInput, error)
}

type wgPeerTrack struct {
	sessionKey    string
	deviceID      string
	userID        string
	username      string
	deviceName    string
	tunnelIP      string
	startedAt     time.Time
	lastHandshake time.Time
	lastSeenAt    time.Time
	lastRawRx     uint64
	lastRawTx     uint64
	accRx         uint64
	accTx         uint64
	open          bool
}

type ovpnActiveTrack struct {
	sessionKey  string
	connectedAt time.Time
	lastSeenAt  time.Time
	bytesRx     uint64
	bytesTx     uint64
}

// HistoryMetricsService reconciles VPN session history rows and serves cached Prometheus exposition metrics.
type HistoryMetricsService struct {
	repo   obsrepo.SessionHistoryRepository
	source LiveTelemetrySource

	mu          sync.Mutex
	recoveredOV bool
	recoveredWG bool
	lastPurge   time.Time
	ovpnOpen    map[string]*ovpnActiveTrack
	wgPeers     map[string]*wgPeerTrack
	metrics     obsmodel.MetricsSnapshot
}

// NewHistoryMetricsService constructs a HistoryMetricsService. repo may be nil when history persistence is disabled.
func NewHistoryMetricsService(repo obsrepo.SessionHistoryRepository, source LiveTelemetrySource) *HistoryMetricsService {
	return &HistoryMetricsService{
		repo:     repo,
		source:   source,
		ovpnOpen: make(map[string]*ovpnActiveTrack),
		wgPeers:  make(map[string]*wgPeerTrack),
	}
}

// RecordPublish updates policy publish outcome counters and duration summary.
func (s *HistoryMetricsService) RecordPublish(applied bool, dur time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if applied {
		s.metrics.PublishAppliedTotal++
	} else {
		s.metrics.PublishFailedTotal++
	}
	s.metrics.PublishDurationSum += dur.Seconds()
	s.metrics.PublishDurationCount++
}

// Sample executes one full observability reconciliation cycle and updates the in-memory metrics snapshot.
func (s *HistoryMetricsService) Sample(ctx context.Context, now time.Time, retentionDays int) {
	s.SampleWith(ctx, now, retentionDays, s.source)
}

// SampleWith executes one observability cycle using an explicitly supplied LiveTelemetrySource.
func (s *HistoryMetricsService) SampleWith(ctx context.Context, now time.Time, retentionDays int, source LiveTelemetrySource) {
	if source == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	input, err := source.Collect(ctx)
	if err != nil {
		return
	}

	ovCount := 0
	if input.OpenVPNLiveOK {
		ovCount = s.reconcileOpenVPN(ctx, now, input.OpenVPNLive, input.DevicesByID)
	}
	wgCount := 0
	if input.WireGuardLiveOK {
		wgCount = s.reconcileWireGuard(ctx, now, input.WireGuardLive, input.DevicesByID)
	}

	if s.repo != nil && retentionDays > 0 {
		s.mu.Lock()
		shouldPurge := s.lastPurge.IsZero() || now.Sub(s.lastPurge) >= 24*time.Hour
		if shouldPurge {
			s.lastPurge = now
		}
		s.mu.Unlock()
		if shouldPurge {
			_, _ = s.repo.PurgeBefore(ctx, now.AddDate(0, 0, -retentionDays))
		}
	}

	policyApplied := 0
	if input.PolicyApplied {
		policyApplied = 1
	}
	gwHealthy := 0
	if input.GatewayHealthy {
		gwHealthy = 1
	}
	dirSuccess := 0
	if input.DirectoryLastSyncSuccess {
		dirSuccess = 1
	}

	s.mu.Lock()
	if input.OpenVPNLiveOK {
		s.metrics.OpenVPNActiveSessions = ovCount
	}
	if input.WireGuardLiveOK {
		s.metrics.WireGuardActivePeers = wgCount
	}
	s.metrics.UsersEnabled = input.UsersEnabled
	s.metrics.UsersDisabled = input.UsersDisabled
	s.metrics.DevicesOpenVPNActive = input.DevicesOpenVPNActive
	s.metrics.DevicesOpenVPNRevoked = input.DevicesOpenVPNRevoked
	s.metrics.DevicesWireGuardActive = input.DevicesWireGuardActive
	s.metrics.DevicesWireGuardRevoked = input.DevicesWireGuardRevoked
	s.metrics.PolicyDesiredVersion = input.PolicyDesiredVersion
	s.metrics.PolicyActiveVersion = input.PolicyActiveVersion
	s.metrics.PolicyApplied = policyApplied
	s.metrics.IsolatedDevices = input.IsolatedDevices
	s.metrics.GatewayHealthy = gwHealthy
	s.metrics.HasServerCertExpiry = input.HasServerCertExpiry
	s.metrics.ServerCertExpirySeconds = input.ServerCertExpirySeconds
	s.metrics.DirectoryLastSyncSuccess = dirSuccess
	s.metrics.DirectoryLastSyncTimestamp = input.DirectoryLastSyncTimestamp
	s.mu.Unlock()
}

// RunLoop samples sessions, history, and Prometheus metrics every 30s until ctx is cancelled.
func (s *HistoryMetricsService) RunLoop(ctx context.Context, retentionDays int) {
	s.RunLoopWith(ctx, retentionDays, s.source)
}

// RunLoopWith samples sessions, history, and Prometheus metrics using source every 30s until ctx is cancelled.
func (s *HistoryMetricsService) RunLoopWith(ctx context.Context, retentionDays int, source LiveTelemetrySource) {
	if retentionDays <= 0 {
		retentionDays = 90
	}
	sampleOnce := func() {
		sCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		s.SampleWith(sCtx, time.Now().UTC(), retentionDays, source)
		cancel()
	}
	sampleOnce()
	ticker := time.NewTicker(ObservabilitySampleInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sampleOnce()
		}
	}
}

// RenderPrometheusMetrics formats the cached metrics snapshot in Prometheus exposition format 0.0.4.
func (s *HistoryMetricsService) RenderPrometheusMetrics() string {
	s.mu.Lock()
	m := s.metrics
	s.mu.Unlock()

	var b strings.Builder
	b.WriteString("# HELP openvpn_active_sessions Current active OpenVPN user sessions.\n")
	b.WriteString("# TYPE openvpn_active_sessions gauge\n")
	fmt.Fprintf(&b, "openvpn_active_sessions %d\n", m.OpenVPNActiveSessions)
	b.WriteString("# HELP wireguard_active_peers Current active WireGuard user peers within handshake window.\n")
	b.WriteString("# TYPE wireguard_active_peers gauge\n")
	fmt.Fprintf(&b, "wireguard_active_peers %d\n", m.WireGuardActivePeers)
	b.WriteString("# HELP vpn_users_total Total non-deleted VPN users by status.\n")
	b.WriteString("# TYPE vpn_users_total gauge\n")
	fmt.Fprintf(&b, "vpn_users_total{status=\"enabled\"} %d\n", m.UsersEnabled)
	fmt.Fprintf(&b, "vpn_users_total{status=\"disabled\"} %d\n", m.UsersDisabled)
	b.WriteString("# HELP vpn_devices_total Total user devices by protocol and status.\n")
	b.WriteString("# TYPE vpn_devices_total gauge\n")
	fmt.Fprintf(&b, "vpn_devices_total{protocol=\"openvpn\",status=\"active\"} %d\n", m.DevicesOpenVPNActive)
	fmt.Fprintf(&b, "vpn_devices_total{protocol=\"openvpn\",status=\"revoked\"} %d\n", m.DevicesOpenVPNRevoked)
	fmt.Fprintf(&b, "vpn_devices_total{protocol=\"wireguard\",status=\"active\"} %d\n", m.DevicesWireGuardActive)
	fmt.Fprintf(&b, "vpn_devices_total{protocol=\"wireguard\",status=\"revoked\"} %d\n", m.DevicesWireGuardRevoked)
	b.WriteString("# HELP vpn_policy_desired_version Desired policy version in repository.\n")
	b.WriteString("# TYPE vpn_policy_desired_version gauge\n")
	fmt.Fprintf(&b, "vpn_policy_desired_version %d\n", m.PolicyDesiredVersion)
	b.WriteString("# HELP vpn_policy_active_version Active policy version confirmed by gateway.\n")
	b.WriteString("# TYPE vpn_policy_active_version gauge\n")
	fmt.Fprintf(&b, "vpn_policy_active_version %d\n", m.PolicyActiveVersion)
	b.WriteString("# HELP vpn_policy_applied Whether the latest policy is currently applied (1=yes, 0=no).\n")
	b.WriteString("# TYPE vpn_policy_applied gauge\n")
	fmt.Fprintf(&b, "vpn_policy_applied %d\n", m.PolicyApplied)
	b.WriteString("# HELP vpn_isolated_devices Number of currently isolated tunnel IP addresses.\n")
	b.WriteString("# TYPE vpn_isolated_devices gauge\n")
	fmt.Fprintf(&b, "vpn_isolated_devices %d\n", m.IsolatedDevices)
	b.WriteString("# HELP vpn_policy_publish_total Total policy publish attempts by outcome.\n")
	b.WriteString("# TYPE vpn_policy_publish_total counter\n")
	fmt.Fprintf(&b, "vpn_policy_publish_total{result=\"applied\"} %d\n", m.PublishAppliedTotal)
	fmt.Fprintf(&b, "vpn_policy_publish_total{result=\"failed\"} %d\n", m.PublishFailedTotal)
	b.WriteString("# HELP vpn_policy_publish_duration_seconds Summary of policy publish durations.\n")
	b.WriteString("# TYPE vpn_policy_publish_duration_seconds summary\n")
	fmt.Fprintf(&b, "vpn_policy_publish_duration_seconds_sum %.6f\n", m.PublishDurationSum)
	fmt.Fprintf(&b, "vpn_policy_publish_duration_seconds_count %d\n", m.PublishDurationCount)
	b.WriteString("# HELP vpn_gateway_healthy Whether gateway policy status is healthy (1=yes, 0=no).\n")
	b.WriteString("# TYPE vpn_gateway_healthy gauge\n")
	fmt.Fprintf(&b, "vpn_gateway_healthy %d\n", m.GatewayHealthy)
	if m.HasServerCertExpiry {
		b.WriteString("# HELP vpn_server_cert_expiry_seconds Seconds until OpenVPN server certificate expires.\n")
		b.WriteString("# TYPE vpn_server_cert_expiry_seconds gauge\n")
		fmt.Fprintf(&b, "vpn_server_cert_expiry_seconds %.0f\n", m.ServerCertExpirySeconds)
	}
	b.WriteString("# HELP vpn_directory_last_sync_success Whether the latest LDAP sync succeeded (1=yes, 0=no).\n")
	b.WriteString("# TYPE vpn_directory_last_sync_success gauge\n")
	fmt.Fprintf(&b, "vpn_directory_last_sync_success %d\n", m.DirectoryLastSyncSuccess)
	if m.DirectoryLastSyncTimestamp > 0 {
		b.WriteString("# HELP vpn_directory_last_sync_timestamp_seconds Unix timestamp of last successful LDAP sync.\n")
		b.WriteString("# TYPE vpn_directory_last_sync_timestamp_seconds gauge\n")
		fmt.Fprintf(&b, "vpn_directory_last_sync_timestamp_seconds %.0f\n", m.DirectoryLastSyncTimestamp)
	}
	return b.String()
}

// QueryHistory returns a paginated slice of persisted VPN session history records.
func (s *HistoryMetricsService) QueryHistory(
	ctx context.Context,
	cmd command.SessionHistoryQueryCommand,
) (response.SessionHistoryPageResponse, error) {
	if s.repo == nil {
		return response.SessionHistoryPageResponse{
			Items:    []obsmodel.SessionHistoryRecord{},
			Total:    0,
			Page:     1,
			PageSize: 20,
		}, nil
	}
	page := cmd.Page
	if page < 1 {
		page = 1
	} else if page > 100000 {
		page = 100000
	}
	pageSize := cmd.PageSize
	if pageSize < 1 {
		pageSize = 20
	} else if pageSize > 100 {
		pageSize = 100
	}
	proto := strings.ToLower(strings.TrimSpace(cmd.Protocol))
	if proto != "" && proto != "openvpn" && proto != "wireguard" {
		return response.SessionHistoryPageResponse{}, obserr.ErrInvalidProtocol
	}
	items, total, err := s.repo.Query(ctx, obsmodel.SessionHistoryFilter{
		Protocol: proto,
		UserID:   strings.TrimSpace(cmd.UserID),
		From:     cmd.From,
		To:       cmd.To,
		Limit:    pageSize,
		Offset:   (page - 1) * pageSize,
	})
	if err != nil {
		return response.SessionHistoryPageResponse{}, err
	}
	return response.SessionHistoryPageResponse{
		Items:    items,
		Total:    total,
		Page:     page,
		PageSize: pageSize,
	}, nil
}

func (s *HistoryMetricsService) reconcileOpenVPN(
	ctx context.Context,
	now time.Time,
	live []LiveOpenVPNSession,
	devices map[string]DeviceOwnerInfo,
) int {
	activeKeys := make([]string, 0, len(live))
	activeSet := make(map[string]bool, len(live))
	count := 0

	for _, sess := range live {
		dev, ok := devices[sess.CommonName]
		if !ok || dev.IsSite {
			continue
		}
		count++
		connAt := sess.ConnectedAt.UTC()
		if connAt.IsZero() {
			connAt = now
		}
		key := fmt.Sprintf("openvpn:%s:%d:%s", sess.CommonName, connAt.Unix(), sess.ClientID)
		activeKeys = append(activeKeys, key)
		activeSet[key] = true
		dur := int64(now.Sub(connAt).Seconds())
		if dur < 0 {
			dur = 0
		}
		if s.repo != nil {
			_ = s.repo.Upsert(ctx, obsmodel.SessionHistoryRecord{
				SessionKey:      key,
				Protocol:        valueobject.ProtocolOpenVPN,
				DeviceID:        dev.DeviceID,
				UserID:          dev.UserID,
				Username:        dev.Username,
				DeviceName:      dev.DeviceName,
				TunnelIP:        sess.TunnelIP,
				RemoteAddr:      sess.RemoteAddress,
				ConnectedAt:     connAt,
				LastSeenAt:      now,
				DurationSeconds: dur,
				BytesRx:         sess.BytesReceived,
				BytesTx:         sess.BytesSent,
			})
		}
		s.mu.Lock()
		s.ovpnOpen[key] = &ovpnActiveTrack{
			sessionKey:  key,
			connectedAt: connAt,
			lastSeenAt:  now,
			bytesRx:     sess.BytesReceived,
			bytesTx:     sess.BytesSent,
		}
		s.mu.Unlock()
	}

	s.mu.Lock()
	var closed []*ovpnActiveTrack
	for key, track := range s.ovpnOpen {
		if !activeSet[key] {
			closed = append(closed, track)
			delete(s.ovpnOpen, key)
		}
	}
	needRecovery := !s.recoveredOV
	s.mu.Unlock()

	if s.repo != nil {
		hadCloseErr := false
		for _, item := range closed {
			closedAt := now
			if !item.lastSeenAt.IsZero() && now.Sub(item.lastSeenAt) > 2*ObservabilitySampleInterval {
				closedAt = item.lastSeenAt
			}
			dur := int64(closedAt.Sub(item.connectedAt).Seconds())
			if dur < 0 {
				dur = 0
			}
			if err := s.repo.Close(ctx, item.sessionKey, closedAt, dur, item.bytesRx, item.bytesTx); err != nil {
				hadCloseErr = true
			}
		}
		if hadCloseErr {
			s.mu.Lock()
			s.recoveredOV = false
			s.mu.Unlock()
		} else if needRecovery {
			if err := s.repo.CloseStaleOpen(ctx, valueobject.ProtocolOpenVPN, activeKeys); err == nil {
				s.mu.Lock()
				s.recoveredOV = true
				s.mu.Unlock()
			}
		}
	}
	return count
}

func (s *HistoryMetricsService) reconcileWireGuard(
	ctx context.Context,
	now time.Time,
	peers []LiveWireGuardPeer,
	devices map[string]DeviceOwnerInfo,
) int {
	activeCount := 0
	activeKeys := make([]string, 0, len(peers))
	seenPeers := make(map[string]bool, len(peers))
	hadCloseErr := false

	for _, p := range peers {
		dev, ok := devices[p.DeviceID]
		if !ok || dev.IsSite {
			continue
		}
		seenPeers[p.DeviceID] = true
		hs := p.LastHandshake.UTC()
		isActive := !hs.IsZero() && now.Sub(hs) <= wireGuardActiveWindow

		s.mu.Lock()
		track, exists := s.wgPeers[p.DeviceID]
		if !exists {
			track = &wgPeerTrack{
				deviceID:      dev.DeviceID,
				userID:        dev.UserID,
				username:      dev.Username,
				deviceName:    dev.DeviceName,
				tunnelIP:      dev.TunnelIP,
				lastRawRx:     p.ReceiveBytes,
				lastRawTx:     p.TransmitBytes,
				lastHandshake: hs,
			}
			s.wgPeers[p.DeviceID] = track
		}

		var deltaRx, deltaTx uint64
		if p.ReceiveBytes >= track.lastRawRx {
			deltaRx = p.ReceiveBytes - track.lastRawRx
		} else {
			deltaRx = p.ReceiveBytes
		}
		if p.TransmitBytes >= track.lastRawTx {
			deltaTx = p.TransmitBytes - track.lastRawTx
		} else {
			deltaTx = p.TransmitBytes
		}
		track.lastRawRx = p.ReceiveBytes
		track.lastRawTx = p.TransmitBytes
		track.deviceName = dev.DeviceName
		track.tunnelIP = dev.TunnelIP
		track.username = dev.Username

		var upsertRec *obsmodel.SessionHistoryRecord
		var closeKey string
		var closeAt time.Time
		var closeDur int64
		var closeRx, closeTx uint64

		if isActive {
			activeCount++
			if !track.open {
				track.open = true
				track.startedAt = hs
				track.sessionKey = fmt.Sprintf("wg:%s:%d", dev.DeviceID, hs.Unix())
				track.accRx = deltaRx
				track.accTx = deltaTx
			} else {
				track.accRx += deltaRx
				track.accTx += deltaTx
			}
			track.lastHandshake = hs
			track.lastSeenAt = now
			dur := int64(now.Sub(track.startedAt).Seconds())
			if dur < 0 {
				dur = 0
			}
			activeKeys = append(activeKeys, track.sessionKey)
			rec := obsmodel.SessionHistoryRecord{
				SessionKey:      track.sessionKey,
				Protocol:        valueobject.ProtocolWireGuard,
				DeviceID:        dev.DeviceID,
				UserID:          dev.UserID,
				Username:        track.username,
				DeviceName:      track.deviceName,
				TunnelIP:        track.tunnelIP,
				ConnectedAt:     track.startedAt,
				LastSeenAt:      now,
				DurationSeconds: dur,
				BytesRx:         track.accRx,
				BytesTx:         track.accTx,
			}
			upsertRec = &rec
		} else if track.open {
			track.open = false
			closeKey = track.sessionKey
			closeAt = track.lastSeenAt
			if closeAt.IsZero() {
				closeAt = now
			}
			closeDur = int64(closeAt.Sub(track.startedAt).Seconds())
			if closeDur < 0 {
				closeDur = 0
			}
			closeRx, closeTx = track.accRx, track.accTx
			track.accRx, track.accTx = 0, 0
		}
		s.mu.Unlock()

		if s.repo != nil {
			if upsertRec != nil {
				_ = s.repo.Upsert(ctx, *upsertRec)
			}
			if closeKey != "" {
				if err := s.repo.Close(ctx, closeKey, closeAt, closeDur, closeRx, closeTx); err != nil {
					hadCloseErr = true
				}
			}
		}
	}

	s.mu.Lock()
	type closedWG struct {
		key string
		at  time.Time
		dur int64
		rx  uint64
		tx  uint64
	}
	var removed []closedWG
	for id, track := range s.wgPeers {
		if !seenPeers[id] {
			if track.open {
				at := track.lastSeenAt
				if at.IsZero() {
					at = now
				}
				dur := int64(at.Sub(track.startedAt).Seconds())
				if dur < 0 {
					dur = 0
				}
				removed = append(removed, closedWG{key: track.sessionKey, at: at, dur: dur, rx: track.accRx, tx: track.accTx})
			}
			delete(s.wgPeers, id)
		}
	}
	needRecovery := !s.recoveredWG
	s.mu.Unlock()

	if s.repo != nil {
		for _, r := range removed {
			if err := s.repo.Close(ctx, r.key, r.at, r.dur, r.rx, r.tx); err != nil {
				hadCloseErr = true
			}
		}
		if hadCloseErr {
			s.mu.Lock()
			s.recoveredWG = false
			s.mu.Unlock()
		} else if needRecovery {
			if err := s.repo.CloseStaleOpen(ctx, valueobject.ProtocolWireGuard, activeKeys); err == nil {
				s.mu.Lock()
				s.recoveredWG = true
				s.mu.Unlock()
			}
		}
	}
	return activeCount
}
