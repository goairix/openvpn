package admin

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/domain"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/gateway"
	"github.com/goairix/openvpn/internal/publish"
)

const minMetricsTokenBytes = 16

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

type adminTelemetrySource struct {
	app *app
}

func (s *adminTelemetrySource) Collect(ctx context.Context) (obsapp.TelemetryInput, error) {
	a := s.app
	state, err := a.options.DB.State(ctx)
	if err != nil {
		return obsapp.TelemetryInput{}, err
	}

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

	devicesByID := make(map[string]obsapp.DeviceOwnerInfo, len(state.Devices))
	ovActive, ovRevoked, wgActive, wgRevoked := 0, 0, 0, 0
	for _, d := range state.Devices {
		u := userMap[d.UserID]
		devicesByID[d.ID] = obsapp.DeviceOwnerInfo{
			DeviceID:   d.ID,
			UserID:     d.UserID,
			Username:   u.Username,
			DeviceName: deviceDisplayName(d),
			Protocol:   valueobject.VPNProtocol(d.Protocol.Effective()),
			TunnelIP:   d.TunnelIP.String(),
			IsSite:     d.SiteID != "",
		}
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

	in := obsapp.TelemetryInput{
		UsersEnabled:            usersEnabled,
		UsersDisabled:           usersDisabled,
		DevicesOpenVPNActive:    ovActive,
		DevicesOpenVPNRevoked:   ovRevoked,
		DevicesWireGuardActive:  wgActive,
		DevicesWireGuardRevoked: wgRevoked,
		DevicesByID:             devicesByID,
	}

	if a.options.Sessions != nil {
		if live, sErr := a.options.Sessions(ctx); sErr == nil {
			in.OpenVPNLiveOK = true
			in.OpenVPNLive = make([]obsapp.LiveOpenVPNSession, len(live))
			for i, sess := range live {
				in.OpenVPNLive[i] = obsapp.LiveOpenVPNSession{
					CommonName:    sess.CommonName,
					ClientID:      sess.ClientID,
					TunnelIP:      sess.TunnelIP,
					RemoteAddress: sess.RemoteAddress,
					ConnectedAt:   sess.ConnectedAt,
					BytesReceived: sess.BytesReceived,
					BytesSent:     sess.BytesSent,
				}
			}
		}
	}

	if a.options.WireGuardPeers != nil {
		if peers, pErr := a.options.WireGuardPeers(ctx); pErr == nil {
			in.WireGuardLiveOK = true
			in.WireGuardLive = make([]obsapp.LiveWireGuardPeer, len(peers))
			for i, p := range peers {
				in.WireGuardLive[i] = obsapp.LiveWireGuardPeer{
					DeviceID:      p.DeviceID,
					LastHandshake: p.LastHandshake,
					ReceiveBytes:  p.ReceiveBytes,
					TransmitBytes: p.TransmitBytes,
				}
			}
		}
	}

	latest, lErr := a.options.DB.Latest(ctx)
	if lErr == nil {
		in.PolicyDesiredVersion = latest.Version
	}
	if a.options.Publisher != nil {
		if status, stErr := a.options.Publisher.Status(ctx); stErr == nil {
			in.PolicyActiveVersion = status.Version
			in.IsolatedDevices = len(status.Isolated)
			if !status.Blocked && !status.ConfigPaused && len(status.Isolated) == 0 && (lErr != nil || publish.RuntimeConfirmed(latest, status)) {
				in.GatewayHealthy = true
			}
			if lErr == nil {
				digest, _ := gateway.SnapshotDigest(latest)
				if latest.Version == status.Version && digest == status.Digest && !status.Blocked && !status.ConfigPaused && len(status.Isolated) == 0 && publish.RuntimeConfirmed(latest, status) {
					in.PolicyApplied = true
				}
			}
		}
	} else {
		a.mu.Lock()
		last := a.last
		a.mu.Unlock()
		in.PolicyActiveVersion = last.Active.Version
		in.IsolatedDevices = len(last.Active.Isolated)
		if last.State == "applied" && (lErr != nil || last.Active.Version == in.PolicyDesiredVersion) {
			in.PolicyApplied = true
			in.GatewayHealthy = true
		}
	}

	if a.options.Diagnostics != nil {
		if diag, dErr := a.options.Diagnostics(ctx); dErr == nil && diag.OpenVPN.ServerCertExpiry != "" {
			if exp, pErr := time.Parse(time.RFC3339, diag.OpenVPN.ServerCertExpiry); pErr == nil {
				in.HasServerCertExpiry = true
				in.ServerCertExpirySeconds = time.Until(exp).Seconds()
			}
		}
	}

	syncStatus := a.currentDirectorySyncStatus()
	if syncStatus.LastSuccessAt != "" {
		if t, pErr := time.Parse(time.RFC3339, syncStatus.LastSuccessAt); pErr == nil {
			in.DirectoryLastSyncTimestamp = float64(t.Unix())
		}
		if syncStatus.LastError == "" {
			in.DirectoryLastSyncSuccess = true
		}
	}
	return in, nil
}

func (a *app) recordPublishMetric(applied bool, dur time.Duration) {
	if a.historyMetricsService != nil {
		a.historyMetricsService.RecordPublish(applied, dur)
	}
}

// SampleObservability collects one snapshot of live OpenVPN sessions, WireGuard peers,
// policy state, and diagnostics into session_history and the in-memory Prometheus metrics cache.
func (a *app) SampleObservability(ctx context.Context, now time.Time, retentionDays int) {
	if a.historyMetricsService != nil {
		a.historyMetricsService.Sample(ctx, now, retentionDays)
	}
}

// RunObservabilityLoop samples sessions, history, and Prometheus metrics every 30s until ctx is cancelled.
func (a *app) RunObservabilityLoop(ctx context.Context, retentionDays int) {
	if a.historyMetricsService != nil {
		a.historyMetricsService.RunLoop(ctx, retentionDays)
	}
}

// MetricsHandler returns an HTTP handler serving cached Prometheus exposition format 0.0.4 metrics.
func (a *app) MetricsHandler(bearerToken string) http.Handler {
	return a.historyMetricsHandler.MetricsHandler(bearerToken)
}

func (a *app) sessionHistory(w http.ResponseWriter, r *http.Request) {
	a.historyMetricsHandler.SessionHistory(w, r)
}
