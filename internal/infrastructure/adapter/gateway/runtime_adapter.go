package gateway

import (
	"context"
	"slices"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
	gatewayruntime "github.com/goairix/openvpn/internal/infrastructure/runtime/coordinator"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/vpn"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/wireguard"
)

// AuditRecorder appends audit entries for gateway runtime actions.
type AuditRecorder interface {
	Record(ctx context.Context, actor, action string) error
}

// RuntimeQueryAdapter wraps optional runtime query functions into gwport.RuntimeQueryPort.
type RuntimeQueryAdapter struct {
	SessionsFn       func(context.Context) ([]vpn.Session, error)
	DisconnectFn     func(context.Context, vpn.SessionTarget) error
	WireGuardPeersFn func(context.Context) ([]wireguard.PeerStatus, error)
	DiagnosticsFn    func(context.Context) (gatewayruntime.Diagnostics, error)
}

var _ gwport.RuntimeQueryPort = (*RuntimeQueryAdapter)(nil)

func (a *RuntimeQueryAdapter) HasSessions() bool       { return a != nil && a.SessionsFn != nil }
func (a *RuntimeQueryAdapter) HasDisconnect() bool     { return a != nil && a.DisconnectFn != nil }
func (a *RuntimeQueryAdapter) HasWireGuardPeers() bool { return a != nil && a.WireGuardPeersFn != nil }
func (a *RuntimeQueryAdapter) HasDiagnostics() bool    { return a != nil && a.DiagnosticsFn != nil }

func (a *RuntimeQueryAdapter) Sessions(ctx context.Context) ([]gwmodel.OpenVPNSession, error) {
	live, err := a.SessionsFn(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]gwmodel.OpenVPNSession, len(live))
	for i, s := range live {
		out[i] = gwmodel.OpenVPNSession{
			CommonName:    s.CommonName,
			ClientID:      s.ClientID,
			TunnelIP:      s.TunnelIP,
			RemoteAddress: s.RemoteAddress,
			ConnectedAt:   s.ConnectedAt,
			BytesReceived: s.BytesReceived,
			BytesSent:     s.BytesSent,
		}
	}
	return out, nil
}

func (a *RuntimeQueryAdapter) Disconnect(ctx context.Context, target gwmodel.SessionTarget) error {
	return a.DisconnectFn(ctx, vpn.SessionTarget{
		ClientID:      target.ClientID,
		CommonName:    target.CommonName,
		RemoteAddress: target.RemoteAddress,
		ConnectedAt:   target.ConnectedAt,
	})
}

func (a *RuntimeQueryAdapter) WireGuardPeers(ctx context.Context) ([]gwmodel.WireGuardPeer, error) {
	peers, err := a.WireGuardPeersFn(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]gwmodel.WireGuardPeer, len(peers))
	for i, p := range peers {
		out[i] = gwmodel.WireGuardPeer{
			DeviceID:      p.DeviceID,
			Endpoint:      p.Endpoint,
			LastHandshake: p.LastHandshake,
			ReceiveBytes:  p.ReceiveBytes,
			TransmitBytes: p.TransmitBytes,
		}
	}
	return out, nil
}

func (a *RuntimeQueryAdapter) Diagnostics(ctx context.Context) (gwmodel.GatewayDiagnostics, error) {
	d, err := a.DiagnosticsFn(ctx)
	if err != nil {
		return gwmodel.GatewayDiagnostics{}, err
	}
	return gwmodel.GatewayDiagnostics{
		ObservedAt: d.ObservedAt,
		OpenVPN: gwmodel.OpenVPNDiagnostics{
			Configured:       d.OpenVPN.Configured,
			Ready:            d.OpenVPN.Ready,
			Protocol:         d.OpenVPN.Protocol,
			ListenIP:         d.OpenVPN.ListenIP,
			Port:             d.OpenVPN.Port,
			Forwarding:       d.OpenVPN.Forwarding,
			TunnelNetwork:    d.OpenVPN.TunnelNetwork,
			ServerCertExpiry: d.OpenVPN.ServerCertExpiry,
			ServerCertDays:   d.OpenVPN.ServerCertDays,
		},
		WireGuard: gwmodel.WireGuardDiagnostics{
			InterfacePresent: d.WireGuard.InterfacePresent,
			ModuleLoaded:     d.WireGuard.ModuleLoaded,
		},
		Firewall: gwmodel.FirewallDiagnostics{
			Version:           d.Firewall.Version,
			Blocked:           d.Firewall.Blocked,
			ConfigPaused:      d.Firewall.ConfigPaused,
			IsolatedCount:     d.Firewall.IsolatedCount,
			AuthorizedDevices: d.Firewall.AuthorizedDevices,
			NAT:               d.Firewall.NAT,
		},
		Kernel: gwmodel.KernelDiagnostics{
			TUNDevice:   d.Kernel.TUNDevice,
			IPv4Forward: d.Kernel.IPv4Forward,
		},
	}, nil
}

// RuntimeReadRepositoryAdapter reads user/site/device summaries from PolicyCommitter.
type RuntimeReadRepositoryAdapter struct {
	committer *uow.PolicyCommitter
	recorder  AuditRecorder
}

var _ gwport.RuntimeReadRepository = (*RuntimeReadRepositoryAdapter)(nil)

// NewRuntimeReadRepositoryAdapter constructs a RuntimeReadRepositoryAdapter.
func NewRuntimeReadRepositoryAdapter(committer *uow.PolicyCommitter, recorder AuditRecorder) *RuntimeReadRepositoryAdapter {
	return &RuntimeReadRepositoryAdapter{
		committer: committer,
		recorder:  recorder,
	}
}

func (r *RuntimeReadRepositoryAdapter) ReadDeviceOwnerSnapshot(ctx context.Context) (gwport.DeviceOwnerSnapshot, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return gwport.DeviceOwnerSnapshot{}, err
	}
	users := make(map[string]gwport.UserSummary, len(state.Users))
	for _, u := range state.Users {
		users[u.ID] = gwport.UserSummary{
			ID:          u.ID,
			Username:    u.Username,
			DisplayName: u.DisplayName,
		}
	}
	sites := make(map[string]gwport.SiteSummary, len(state.Sites))
	for id, s := range state.Sites {
		mappings := make([]valueobject.PrefixMapping, len(s.Mappings))
		for i, m := range s.Mappings {
			mappings[i] = valueobject.PrefixMapping{Real: m.Real, Access: m.Access}
		}
		sites[id] = gwport.SiteSummary{
			ID:            s.ID,
			Name:          s.Name,
			DeploymentID:  s.DeploymentID,
			Protocol:      valueobject.VPNProtocol(s.Protocol),
			AccessMode:    valueobject.SiteAccessMode(s.AccessMode),
			Prefixes:      slices.Clone(s.Prefixes),
			Mappings:      mappings,
			MappingPort:   s.MappingPort,
			TunnelAddress: s.TunnelAddress,
			HAGroupID:     s.HAGroupID,
			HAPriority:    s.HAPriority,
			Enabled:       s.Enabled,
			Deleted:       s.Deleted,
		}
	}
	devices := make([]gwport.DeviceSummary, len(state.Devices))
	for i, d := range state.Devices {
		devices[i] = gwport.DeviceSummary{
			ID:             d.ID,
			Name:           d.Name,
			Protocol:       valueobject.VPNProtocol(d.Protocol),
			UserID:         d.UserID,
			SiteID:         d.SiteID,
			TunnelIP:       d.TunnelIP,
			Enabled:        d.Enabled,
			AccountProfile: d.AccountProfile,
			Pending:        d.Pending,
			DeliveryUntil:  d.DeliveryUntil,
			Revoked:        d.Revoked,
			CreatedAt:      d.CreatedAt,
		}
	}
	ports := (domain.WireGuardConfig{}).EffectiveMappingPorts()
	if state.WireGuard != nil {
		ports = state.WireGuard.EffectiveMappingPorts()
	}
	return gwport.DeviceOwnerSnapshot{
		Users:        users,
		Sites:        sites,
		Devices:      devices,
		MappingPorts: valueobject.UDPPortRange{Start: ports.Start, End: ports.End},
	}, nil
}

func (r *RuntimeReadRepositoryAdapter) RecordAudit(ctx context.Context, actor, action string) error {
	if r.recorder == nil {
		return nil
	}
	return r.recorder.Record(ctx, actor, action)
}
