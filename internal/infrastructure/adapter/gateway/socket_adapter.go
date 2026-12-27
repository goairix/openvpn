// Package gateway provides Unix socket transport adapters for gateway policy publication.
package gateway

import (
	"context"
	"net/netip"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwport "github.com/goairix/openvpn/internal/domain/gateway/port"
	gwrepo "github.com/goairix/openvpn/internal/infrastructure/persistence/repository/gateway"
	legacygw "github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

// RawGatewayClient matches the Unix socket client methods implemented by internal/gateway.Client.
type RawGatewayClient interface {
	ApplyPolicy(context.Context, legacygw.Snapshot) (legacygw.PolicyStatus, error)
	ReadPolicy(context.Context) (legacygw.PolicyStatus, error)
	Isolate(context.Context, uint64, []netip.Addr) (legacygw.PolicyStatus, error)
}

// SocketTransportAdapter adapts RawGatewayClient to domain/gateway/port.GatewayTransport.
type SocketTransportAdapter struct {
	client RawGatewayClient
}

var _ gwport.GatewayTransport = (*SocketTransportAdapter)(nil)

// NewSocketTransportAdapter wraps client as a GatewayTransport.
func NewSocketTransportAdapter(client RawGatewayClient) *SocketTransportAdapter {
	return &SocketTransportAdapter{client: client}
}

func (a *SocketTransportAdapter) SnapshotDigest(snapshot accessmodel.PolicySnapshot) (string, error) {
	return legacygw.SnapshotDigest(gwrepo.ToDomainSnapshot(snapshot))
}

func (a *SocketTransportAdapter) ApplyPolicy(ctx context.Context, snapshot accessmodel.PolicySnapshot) (gwmodel.PolicyStatus, error) {
	st, err := a.client.ApplyPolicy(ctx, gwrepo.ToDomainSnapshot(snapshot))
	if err != nil {
		return gwmodel.PolicyStatus{}, err
	}
	return FromLegacyPolicyStatus(st), nil
}

func (a *SocketTransportAdapter) ReadPolicy(ctx context.Context) (gwmodel.PolicyStatus, error) {
	st, err := a.client.ReadPolicy(ctx)
	if err != nil {
		return gwmodel.PolicyStatus{}, err
	}
	return FromLegacyPolicyStatus(st), nil
}

func (a *SocketTransportAdapter) Isolate(ctx context.Context, version uint64, addresses []netip.Addr) (gwmodel.PolicyStatus, error) {
	st, err := a.client.Isolate(ctx, version, addresses)
	if err != nil {
		return gwmodel.PolicyStatus{}, err
	}
	return FromLegacyPolicyStatus(st), nil
}

// FromLegacyPolicyStatus converts internal/gateway.PolicyStatus into domain/gateway/model.PolicyStatus.
func FromLegacyPolicyStatus(st legacygw.PolicyStatus) gwmodel.PolicyStatus {
	var rt *gwmodel.RuntimeStatus
	if st.Runtime != nil {
		r := gwmodel.RuntimeStatus{
			Version: st.Runtime.Version,
			Digest:  st.Runtime.Digest,
			Pending: st.Runtime.Pending,
		}
		rt = &r
	}
	return gwmodel.PolicyStatus{
		Version:           st.Version,
		Digest:            st.Digest,
		Blocked:           st.Blocked,
		ConfigPaused:      st.ConfigPaused,
		Isolated:          st.Isolated,
		Runtime:           rt,
		EdgeMuxListenAddr: st.EdgeMuxListenAddr,
	}
}
