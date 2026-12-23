package admin

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/gateway"
	"github.com/goairix/openvpn/internal/publish"
	"github.com/goairix/openvpn/internal/runtime/vpn"
	"github.com/goairix/openvpn/internal/runtime/wireguard"
)

const (
	observabilitySampleInterval = 30 * time.Second
	wireGuardActiveWindow       = 180 * time.Second
	minMetricsTokenBytes        = 16
)

type wgPeerTrack struct {
	sessionKey    string
	deviceID      string
	userID        string
	username      string
	deviceName    string
	tunnelIP      string
	remoteAddr    string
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

type metricsState struct {
	openVPNActiveSessions      int
	wireGuardActivePeers       int
	usersEnabled               int
	usersDisabled              int
	devicesOpenVPNActive       int
	devicesOpenVPNRevoked      int
	devicesWireGuardActive     int
	devicesWireGuardRevoked    int
	policyDesiredVersion       uint64
	policyActiveVersion        uint64
	policyApplied              int
	isolatedDevices            int
	gatewayHealthy             int
	serverCertExpirySeconds    float64
	hasServerCertExpiry        bool
	directoryLastSyncSuccess   int
	directoryLastSyncTimestamp float64
	publishAppliedTotal        uint64
	publishFailedTotal         uint64
	publishDurationSum         float64
	publishDurationCount       uint64
}

type observabilityTracker struct {
	mu          sync.Mutex
	recoveredOV bool
	recoveredWG bool
	lastPurge   time.Time
	ovpnOpen    map[string]*ovpnActiveTrack
	wgPeers     map[string]*wgPeerTrack
	metrics     metricsState
}

func newObservabilityTracker() *observabilityTracker {
	return &observabilityTracker{
		ovpnOpen: make(map[string]*ovpnActiveTrack),
		wgPeers:  make(map[string]*wgPeerTrack),
	}
}

func resolveHistoryStore(options Options) domain.SessionHistoryStore {
	if options.HistoryStore != nil {
		return options.HistoryStore
	}
	if provider, ok := options.DB.(interface {
		SessionHistoryStore() domain.SessionHistoryStore
	}); ok {
		return provider.SessionHistoryStore()
	}
	if direct, ok := options.DB.(domain.SessionHistoryStore); ok {
		return direct
	}
	return nil
}

// ValidateMetricsListener ensures -metrics-addr is a valid host:port and rejects
// unauthenticated exposure on non-loopback interfaces.
func ValidateMetricsListener(address, bearerToken string) error {
	if strings.TrimSpace(address) == "" {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid metrics listen address %q: %w", address, err)
	}
	if bearerToken != "" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		return nil
	}
	if strings.EqualFold(host, "localhost") {
		return nil
	}
	return fmt.Errorf("metrics listener %q on a non-loopback address requires -metrics-token-file", address)
}

// LoadMetricsToken reads and validates the optional Prometheus bearer token file (>=16 bytes).
func LoadMetricsToken(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read metrics token file: %w", err)
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < minMetricsTokenBytes {
		return "", fmt.Errorf("metrics token must be at least %d bytes", minMetricsTokenBytes)
	}
	return token, nil
}

func (a *app) recordPublishMetric(applied bool, dur time.Duration) {
	if a.obs == nil {
		return
	}
	a.obs.mu.Lock()
	defer a.obs.mu.Unlock()
	if applied {
		a.obs.metrics.publishAppliedTotal++
	} else {
		a.obs.metrics.publishFailedTotal++
	}
	a.obs.metrics.publishDurationSum += dur.Seconds()
	a.obs.metrics.publishDurationCount++
}

// SampleObservability collects one snapshot of live OpenVPN sessions, WireGuard peers,
// policy state, and diagnostics into session_history and the in-memory Prometheus metrics cache.
func (a *app) SampleObservability(ctx context.Context, now time.Time, retentionDays int) {
	if a.obs == nil {
		return
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	state, err := a.options.DB.State(ctx)
	if err != nil {
		return
	}

	// Index user devices (exclude dedicated site nodes from user session_history).
	userMap := make(map[string]domain.User, len(state.Users))
	usersEnabled, usersDisabled := 0, 0
	for _, u := range state.Users {
		userMap[u.ID] = u
		if u.Deleted {
			continue
		}
		if u.Enabled && !u.SourceDisabled {
			usersEnabled++
		} else {
			usersDisabled++
		}
	}
	devMap := make(map[string]domain.Device, len(state.Devices))
	ovActive, ovRevoked, wgActive, wgRevoked := 0, 0, 0, 0
	for _, d := range state.Devices {
		devMap[d.ID] = d
		if d.SiteID != "" {
			continue
		}
		if d.Protocol.Effective() == domain.ProtocolWireGuard {
			if d.Revoked {
				wgRevoked++
			} else if d.Enabled {
				wgActive++
			}
		} else {
			if d.Revoked {
				ovRevoked++
			} else if d.Enabled {
				ovActive++
			}
		}
	}

	// 1. Sample OpenVPN live sessions (never close rows or zero gauges if RPC fails).
	ovCount := 0
	ovOK := false
	if a.options.Sessions != nil {
		if live, sErr := a.options.Sessions(ctx); sErr == nil {
			ovCount = a.reconcileOpenVPNHistory(ctx, now, live, devMap, userMap)
			ovOK = true
		}
	}

	// 2. Sample WireGuard peers with cumulative delta tracking (never close rows or zero gauges if RPC fails).
	wgCount := 0
	wgOK := false
	if a.options.WireGuardPeers != nil {
		if peers, pErr := a.options.WireGuardPeers(ctx); pErr == nil {
			wgCount = a.reconcileWireGuardHistory(ctx, now, peers, devMap, userMap)
			wgOK = true
		}
	}

	// 3. Periodic retention cleanup (once per 24h).
	if a.historyStore != nil && retentionDays > 0 {
		a.obs.mu.Lock()
		shouldPurge := a.obs.lastPurge.IsZero() || now.Sub(a.obs.lastPurge) >= 24*time.Hour
		if shouldPurge {
			a.obs.lastPurge = now
		}
		a.obs.mu.Unlock()
		if shouldPurge {
			_, _ = a.historyStore.PurgeOldSessionHistory(ctx, now.AddDate(0, 0, -retentionDays))
		}
	}

	// 4. Refresh cached Prometheus metrics snapshot (zero per-scrape gateway RPCs).
	var desiredVer, activeVer uint64
	var policyApplied, isolatedCount, gwHealthy int
	latest, lErr := a.options.DB.Latest(ctx)
	if lErr == nil {
		desiredVer = latest.Version
	}
	if a.options.Publisher != nil {
		if status, stErr := a.options.Publisher.Status(ctx); stErr == nil {
			activeVer = status.Version
			isolatedCount = len(status.Isolated)
			if !status.Blocked && !status.ConfigPaused && len(status.Isolated) == 0 && (lErr != nil || publish.RuntimeConfirmed(latest, status)) {
				gwHealthy = 1
			}
			if lErr == nil {
				digest, _ := gateway.SnapshotDigest(latest)
				if latest.Version == status.Version && digest == status.Digest && !status.Blocked && !status.ConfigPaused && len(status.Isolated) == 0 && publish.RuntimeConfirmed(latest, status) {
					policyApplied = 1
				}
			}
		}
	} else {
		a.mu.Lock()
		last := a.last
		a.mu.Unlock()
		activeVer = last.Active.Version
		isolatedCount = len(last.Active.Isolated)
		if last.State == "applied" && (lErr != nil || last.Active.Version == desiredVer) {
			policyApplied = 1
			gwHealthy = 1
		}
	}

	hasCert := false
	var certSec float64
	if a.options.Diagnostics != nil {
		if diag, dErr := a.options.Diagnostics(ctx); dErr == nil && diag.OpenVPN.ServerCertExpiry != "" {
			if exp, pErr := time.Parse(time.RFC3339, diag.OpenVPN.ServerCertExpiry); pErr == nil {
				hasCert = true
				certSec = time.Until(exp).Seconds()
			}
		}
	}

	syncStatus := a.currentDirectorySyncStatus()
	dirSuccess := 0
	var dirTS float64
	if syncStatus.LastSuccessAt != "" {
		if t, pErr := time.Parse(time.RFC3339, syncStatus.LastSuccessAt); pErr == nil {
			dirTS = float64(t.Unix())
		}
		if syncStatus.LastError == "" {
			dirSuccess = 1
		}
	}

	a.obs.mu.Lock()
	if ovOK {
		a.obs.metrics.openVPNActiveSessions = ovCount
	}
	if wgOK {
		a.obs.metrics.wireGuardActivePeers = wgCount
	}
	a.obs.metrics.usersEnabled = usersEnabled
	a.obs.metrics.usersDisabled = usersDisabled
	a.obs.metrics.devicesOpenVPNActive = ovActive
	a.obs.metrics.devicesOpenVPNRevoked = ovRevoked
	a.obs.metrics.devicesWireGuardActive = wgActive
	a.obs.metrics.devicesWireGuardRevoked = wgRevoked
	a.obs.metrics.policyDesiredVersion = desiredVer
	a.obs.metrics.policyActiveVersion = activeVer
	a.obs.metrics.policyApplied = policyApplied
	a.obs.metrics.isolatedDevices = isolatedCount
	a.obs.metrics.gatewayHealthy = gwHealthy
	a.obs.metrics.hasServerCertExpiry = hasCert
	a.obs.metrics.serverCertExpirySeconds = certSec
	a.obs.metrics.directoryLastSyncSuccess = dirSuccess
	a.obs.metrics.directoryLastSyncTimestamp = dirTS
	a.obs.mu.Unlock()
}

func (a *app) reconcileOpenVPNHistory(ctx context.Context, now time.Time, live []vpn.Session, devMap map[string]domain.Device, userMap map[string]domain.User) int {
	activeKeys := make([]string, 0, len(live))
	activeSet := make(map[string]bool, len(live))
	count := 0

	for _, s := range live {
		dev, ok := devMap[s.CommonName]
		if !ok || dev.SiteID != "" {
			continue
		}
		count++
		u := userMap[dev.UserID]
		connAt := s.ConnectedAt.UTC()
		if connAt.IsZero() {
			connAt = now
		}
		key := fmt.Sprintf("openvpn:%s:%d:%s", s.CommonName, connAt.Unix(), s.ClientID)
		activeKeys = append(activeKeys, key)
		activeSet[key] = true
		dur := int64(now.Sub(connAt).Seconds())
		if dur < 0 {
			dur = 0
		}
		if a.historyStore != nil {
			_ = a.historyStore.UpsertSessionHistory(ctx, domain.SessionHistoryRecord{
				SessionKey:      key,
				Protocol:        domain.ProtocolOpenVPN,
				DeviceID:        dev.ID,
				UserID:          dev.UserID,
				Username:        u.Username,
				DeviceName:      deviceDisplayName(dev),
				TunnelIP:        s.TunnelIP,
				RemoteAddr:      s.RemoteAddress,
				ConnectedAt:     connAt,
				LastSeenAt:      now,
				DurationSeconds: dur,
				BytesRx:         s.BytesReceived,
				BytesTx:         s.BytesSent,
			})
		}
		a.obs.mu.Lock()
		a.obs.ovpnOpen[key] = &ovpnActiveTrack{
			sessionKey:  key,
			connectedAt: connAt,
			lastSeenAt:  now,
			bytesRx:     s.BytesReceived,
			bytesTx:     s.BytesSent,
		}
		a.obs.mu.Unlock()
	}

	// Close sessions that disappeared since last poll.
	a.obs.mu.Lock()
	var closed []*ovpnActiveTrack
	for key, track := range a.obs.ovpnOpen {
		if !activeSet[key] {
			closed = append(closed, track)
			delete(a.obs.ovpnOpen, key)
		}
	}
	needRecovery := !a.obs.recoveredOV
	a.obs.mu.Unlock()

	if a.historyStore != nil {
		hadCloseErr := false
		for _, item := range closed {
			closedAt := now
			if !item.lastSeenAt.IsZero() && now.Sub(item.lastSeenAt) > 2*observabilitySampleInterval {
				closedAt = item.lastSeenAt
			}
			dur := int64(closedAt.Sub(item.connectedAt).Seconds())
			if dur < 0 {
				dur = 0
			}
			if err := a.historyStore.CloseSessionHistory(ctx, item.sessionKey, closedAt, dur, item.bytesRx, item.bytesTx); err != nil {
				hadCloseErr = true
			}
		}
		if hadCloseErr {
			a.obs.mu.Lock()
			a.obs.recoveredOV = false
			a.obs.mu.Unlock()
		} else if needRecovery {
			if err := a.historyStore.CloseStaleOpenSessions(ctx, domain.ProtocolOpenVPN, activeKeys); err == nil {
				a.obs.mu.Lock()
				a.obs.recoveredOV = true
				a.obs.mu.Unlock()
			}
		}
	}
	return count
}

func (a *app) reconcileWireGuardHistory(ctx context.Context, now time.Time, peers []wireguard.PeerStatus, devMap map[string]domain.Device, userMap map[string]domain.User) int {
	activeCount := 0
	activeKeys := make([]string, 0, len(peers))
	seenPeers := make(map[string]bool, len(peers))
	hadCloseErr := false

	for _, p := range peers {
		dev, ok := devMap[p.DeviceID]
		if !ok || dev.SiteID != "" {
			continue
		}
		seenPeers[p.DeviceID] = true
		u := userMap[dev.UserID]
		hs := p.LastHandshake.UTC()
		isActive := !hs.IsZero() && now.Sub(hs) <= wireGuardActiveWindow

		a.obs.mu.Lock()
		track, exists := a.obs.wgPeers[p.DeviceID]
		if !exists {
			// Establish baseline without attributing historical counter bytes to a newly observed window.
			track = &wgPeerTrack{
				deviceID:      dev.ID,
				userID:        dev.UserID,
				username:      u.Username,
				deviceName:    deviceDisplayName(dev),
				tunnelIP:      dev.TunnelIP.String(),
				lastRawRx:     p.ReceiveBytes,
				lastRawTx:     p.TransmitBytes,
				lastHandshake: hs,
			}
			a.obs.wgPeers[p.DeviceID] = track
		}

		// Compute positive counter deltas (handling gateway restart / counter reset cleanly).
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
		track.deviceName = deviceDisplayName(dev)
		track.tunnelIP = dev.TunnelIP.String()
		track.username = u.Username

		var upsertRec *domain.SessionHistoryRecord
		var closeKey string
		var closeAt time.Time
		var closeDur int64
		var closeRx, closeTx uint64

		if isActive {
			activeCount++
			if !track.open {
				track.open = true
				track.startedAt = hs
				track.sessionKey = fmt.Sprintf("wg:%s:%d", dev.ID, hs.Unix())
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
			rec := domain.SessionHistoryRecord{
				SessionKey:      track.sessionKey,
				Protocol:        domain.ProtocolWireGuard,
				DeviceID:        dev.ID,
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
		a.obs.mu.Unlock()

		if a.historyStore != nil {
			if upsertRec != nil {
				_ = a.historyStore.UpsertSessionHistory(ctx, *upsertRec)
			}
			if closeKey != "" {
				if err := a.historyStore.CloseSessionHistory(ctx, closeKey, closeAt, closeDur, closeRx, closeTx); err != nil {
					hadCloseErr = true
				}
			}
		}
	}

	// Close any open WireGuard sessions whose peers were removed/revoked.
	a.obs.mu.Lock()
	type closedWG struct {
		key string
		at  time.Time
		dur int64
		rx  uint64
		tx  uint64
	}
	var removed []closedWG
	for id, track := range a.obs.wgPeers {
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
			delete(a.obs.wgPeers, id)
		}
	}
	needRecovery := !a.obs.recoveredWG
	a.obs.mu.Unlock()

	if a.historyStore != nil {
		for _, r := range removed {
			if err := a.historyStore.CloseSessionHistory(ctx, r.key, r.at, r.dur, r.rx, r.tx); err != nil {
				hadCloseErr = true
			}
		}
		if hadCloseErr {
			a.obs.mu.Lock()
			a.obs.recoveredWG = false
			a.obs.mu.Unlock()
		} else if needRecovery {
			if err := a.historyStore.CloseStaleOpenSessions(ctx, domain.ProtocolWireGuard, activeKeys); err == nil {
				a.obs.mu.Lock()
				a.obs.recoveredWG = true
				a.obs.mu.Unlock()
			}
		}
	}
	return activeCount
}

// RunObservabilityLoop samples sessions, history, and Prometheus metrics every 30s until ctx is cancelled.
func (a *app) RunObservabilityLoop(ctx context.Context, retentionDays int) {
	if retentionDays <= 0 {
		retentionDays = 90
	}
	sampleOnce := func() {
		sCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		a.SampleObservability(sCtx, time.Now().UTC(), retentionDays)
		cancel()
	}
	sampleOnce()
	ticker := time.NewTicker(observabilitySampleInterval)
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

// MetricsHandler returns an HTTP handler serving cached Prometheus exposition format 0.0.4 metrics
// with optional constant-time Bearer token authentication and zero per-scrape gateway RPC calls.
func (a *app) MetricsHandler(bearerToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if bearerToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == r.Header.Get("Authorization") || subtle.ConstantTimeCompare([]byte(got), []byte(bearerToken)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		a.obs.mu.Lock()
		m := a.obs.metrics
		a.obs.mu.Unlock()

		var b strings.Builder
		b.WriteString("# HELP openvpn_active_sessions Current active OpenVPN user sessions.\n")
		b.WriteString("# TYPE openvpn_active_sessions gauge\n")
		fmt.Fprintf(&b, "openvpn_active_sessions %d\n", m.openVPNActiveSessions)
		b.WriteString("# HELP wireguard_active_peers Current active WireGuard user peers within handshake window.\n")
		b.WriteString("# TYPE wireguard_active_peers gauge\n")
		fmt.Fprintf(&b, "wireguard_active_peers %d\n", m.wireGuardActivePeers)
		b.WriteString("# HELP vpn_users_total Total non-deleted VPN users by status.\n")
		b.WriteString("# TYPE vpn_users_total gauge\n")
		fmt.Fprintf(&b, "vpn_users_total{status=\"enabled\"} %d\n", m.usersEnabled)
		fmt.Fprintf(&b, "vpn_users_total{status=\"disabled\"} %d\n", m.usersDisabled)
		b.WriteString("# HELP vpn_devices_total Total user devices by protocol and status.\n")
		b.WriteString("# TYPE vpn_devices_total gauge\n")
		fmt.Fprintf(&b, "vpn_devices_total{protocol=\"openvpn\",status=\"active\"} %d\n", m.devicesOpenVPNActive)
		fmt.Fprintf(&b, "vpn_devices_total{protocol=\"openvpn\",status=\"revoked\"} %d\n", m.devicesOpenVPNRevoked)
		fmt.Fprintf(&b, "vpn_devices_total{protocol=\"wireguard\",status=\"active\"} %d\n", m.devicesWireGuardActive)
		fmt.Fprintf(&b, "vpn_devices_total{protocol=\"wireguard\",status=\"revoked\"} %d\n", m.devicesWireGuardRevoked)
		b.WriteString("# HELP vpn_policy_desired_version Desired policy version in repository.\n")
		b.WriteString("# TYPE vpn_policy_desired_version gauge\n")
		fmt.Fprintf(&b, "vpn_policy_desired_version %d\n", m.policyDesiredVersion)
		b.WriteString("# HELP vpn_policy_active_version Active policy version confirmed by gateway.\n")
		b.WriteString("# TYPE vpn_policy_active_version gauge\n")
		fmt.Fprintf(&b, "vpn_policy_active_version %d\n", m.policyActiveVersion)
		b.WriteString("# HELP vpn_policy_applied Whether the latest policy is currently applied (1=yes, 0=no).\n")
		b.WriteString("# TYPE vpn_policy_applied gauge\n")
		fmt.Fprintf(&b, "vpn_policy_applied %d\n", m.policyApplied)
		b.WriteString("# HELP vpn_isolated_devices Number of currently isolated tunnel IP addresses.\n")
		b.WriteString("# TYPE vpn_isolated_devices gauge\n")
		fmt.Fprintf(&b, "vpn_isolated_devices %d\n", m.isolatedDevices)
		b.WriteString("# HELP vpn_policy_publish_total Total policy publish attempts by outcome.\n")
		b.WriteString("# TYPE vpn_policy_publish_total counter\n")
		fmt.Fprintf(&b, "vpn_policy_publish_total{result=\"applied\"} %d\n", m.publishAppliedTotal)
		fmt.Fprintf(&b, "vpn_policy_publish_total{result=\"failed\"} %d\n", m.publishFailedTotal)
		b.WriteString("# HELP vpn_policy_publish_duration_seconds Summary of policy publish durations.\n")
		b.WriteString("# TYPE vpn_policy_publish_duration_seconds summary\n")
		fmt.Fprintf(&b, "vpn_policy_publish_duration_seconds_sum %.6f\n", m.publishDurationSum)
		fmt.Fprintf(&b, "vpn_policy_publish_duration_seconds_count %d\n", m.publishDurationCount)
		b.WriteString("# HELP vpn_gateway_healthy Whether gateway policy status is healthy (1=yes, 0=no).\n")
		b.WriteString("# TYPE vpn_gateway_healthy gauge\n")
		fmt.Fprintf(&b, "vpn_gateway_healthy %d\n", m.gatewayHealthy)
		if m.hasServerCertExpiry {
			b.WriteString("# HELP vpn_server_cert_expiry_seconds Seconds until OpenVPN server certificate expires.\n")
			b.WriteString("# TYPE vpn_server_cert_expiry_seconds gauge\n")
			fmt.Fprintf(&b, "vpn_server_cert_expiry_seconds %.0f\n", m.serverCertExpirySeconds)
		}
		b.WriteString("# HELP vpn_directory_last_sync_success Whether the latest LDAP sync succeeded (1=yes, 0=no).\n")
		b.WriteString("# TYPE vpn_directory_last_sync_success gauge\n")
		fmt.Fprintf(&b, "vpn_directory_last_sync_success %d\n", m.directoryLastSyncSuccess)
		if m.directoryLastSyncTimestamp > 0 {
			b.WriteString("# HELP vpn_directory_last_sync_timestamp_seconds Unix timestamp of last successful LDAP sync.\n")
			b.WriteString("# TYPE vpn_directory_last_sync_timestamp_seconds gauge\n")
			fmt.Fprintf(&b, "vpn_directory_last_sync_timestamp_seconds %.0f\n", m.directoryLastSyncTimestamp)
		}

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(b.String()))
		}
	})
}

func (a *app) sessionHistory(w http.ResponseWriter, r *http.Request) {
	if a.historyStore == nil {
		write(w, 200, map[string]any{"Items": []domain.SessionHistoryRecord{}, "Total": 0, "Page": 1, "PageSize": 20})
		return
	}
	q := r.URL.Query()
	page := 1
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			page = min(parsed, 100000)
		}
	}
	pageSize := 20
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			pageSize = min(parsed, 100)
		}
	}
	proto := strings.ToLower(strings.TrimSpace(q.Get("protocol")))
	if proto != "" && proto != "openvpn" && proto != "wireguard" {
		fail(w, 400, errors.New("不支持的协议筛选条件"))
		return
	}
	filter := domain.SessionHistoryFilter{
		Protocol: proto,
		UserID:   strings.TrimSpace(q.Get("userId")),
		Limit:    pageSize,
		Offset:   (page - 1) * pageSize,
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			fail(w, 400, errors.New("起始时间格式无效"))
			return
		}
		filter.From = parsed.UTC()
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			fail(w, 400, errors.New("结束时间格式无效"))
			return
		}
		filter.To = parsed.UTC()
	}
	items, total, err := a.historyStore.QuerySessionHistory(r.Context(), filter)
	if err != nil {
		fail(w, 500, err)
		return
	}
	write(w, 200, map[string]any{
		"Items":    items,
		"Total":    total,
		"Page":     page,
		"PageSize": pageSize,
	})
}
