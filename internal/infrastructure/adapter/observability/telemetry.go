package observability

import (
	"context"
	"strings"
	"time"

	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	gwsvc "github.com/goairix/openvpn/internal/domain/gateway/service"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// TelemetryCollector implements obsapp.LiveTelemetrySource without coupling to HTTP handlers.
type TelemetryCollector struct {
	committer   *uow.PolicyCommitter
	snapshots   gwrepo.PolicySnapshotRepository
	transport   gwport.GatewayTransport
	planner     *gwsvc.RevocationPlanner
	coordinator *gwapp.PublishCoordinator
	runtime     gwport.RuntimeQueryPort
	directory   *idapp.DirectoryService
}

var _ obsapp.LiveTelemetrySource = (*TelemetryCollector)(nil)

// NewTelemetryCollector constructs a TelemetryCollector.
func NewTelemetryCollector(
	committer *uow.PolicyCommitter,
	snapshots gwrepo.PolicySnapshotRepository,
	transport gwport.GatewayTransport,
	planner *gwsvc.RevocationPlanner,
	coordinator *gwapp.PublishCoordinator,
	runtime gwport.RuntimeQueryPort,
	directory *idapp.DirectoryService,
) *TelemetryCollector {
	return &TelemetryCollector{
		committer:   committer,
		snapshots:   snapshots,
		transport:   transport,
		planner:     planner,
		coordinator: coordinator,
		runtime:     runtime,
		directory:   directory,
	}
}

// Collect gathers one consistent snapshot of users, devices, live sessions/peers, policy status, and cert expiry.
func (c *TelemetryCollector) Collect(ctx context.Context) (obsapp.TelemetryInput, error) {
	state, err := c.committer.ReadState(ctx)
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
		name := strings.TrimSpace(d.Name)
		if name == "" {
			name = "默认设备"
		}
		devicesByID[d.ID] = obsapp.DeviceOwnerInfo{
			DeviceID:   d.ID,
			UserID:     d.UserID,
			Username:   u.Username,
			DeviceName: name,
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

	if c.runtime != nil && c.runtime.HasSessions() {
		if live, sErr := c.runtime.Sessions(ctx); sErr == nil {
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
	if c.runtime != nil && c.runtime.HasWireGuardPeers() {
		if peers, pErr := c.runtime.WireGuardPeers(ctx); pErr == nil {
			in.WireGuardLiveOK = true
			in.WireGuardLive = make([]obsapp.LiveWireGuardPeer, len(peers))
			for i, p := range peers {
				in.WireGuardLive[i] = obsapp.LiveWireGuardPeer{
					DeviceID:      p.DeviceID,
					Endpoint:      p.Endpoint,
					LastHandshake: p.LastHandshake,
					ReceiveBytes:  p.ReceiveBytes,
					TransmitBytes: p.TransmitBytes,
				}
			}
		}
	}

	var latestErr error
	latest, latestErr := c.snapshots.Latest(ctx)
	if latestErr == nil {
		in.PolicyDesiredVersion = latest.Version
	}
	if c.coordinator != nil && c.transport != nil {
		if status, stErr := c.coordinator.Status(ctx); stErr == nil {
			in.PolicyActiveVersion = status.Version
			in.IsolatedDevices = len(status.Isolated)
			confirmed := latestErr != nil || c.planner.RuntimeConfirmed(latest, status)
			if !status.Blocked && !status.ConfigPaused && len(status.Isolated) == 0 && confirmed {
				in.GatewayHealthy = true
			}
			if latestErr == nil {
				digest, _ := c.transport.SnapshotDigest(latest)
				if latest.Version == status.Version && digest == status.Digest &&
					!status.Blocked && !status.ConfigPaused && len(status.Isolated) == 0 && confirmed {
					in.PolicyApplied = true
				}
			}
		}
	}

	if c.runtime != nil && c.runtime.HasDiagnostics() {
		if diag, dErr := c.runtime.Diagnostics(ctx); dErr == nil && diag.OpenVPN.ServerCertExpiry != "" {
			if exp, pErr := time.Parse(time.RFC3339, diag.OpenVPN.ServerCertExpiry); pErr == nil {
				in.HasServerCertExpiry = true
				in.ServerCertExpirySeconds = time.Until(exp).Seconds()
			}
		}
	}

	if c.directory != nil {
		syncStatus := c.directory.SyncStatus()
		if syncStatus.LastSuccessAt != "" {
			if t, pErr := time.Parse(time.RFC3339, syncStatus.LastSuccessAt); pErr == nil {
				in.DirectoryLastSyncTimestamp = float64(t.Unix())
			}
			if syncStatus.LastError == "" {
				in.DirectoryLastSyncSuccess = true
			}
		}
	}
	return in, nil
}
