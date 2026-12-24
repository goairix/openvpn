// Package port defines outbound gateway transport ports implemented by the Unix socket client adapter.
package port

import (
	"context"
	"net/netip"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
)

// GatewayTransport applies policy snapshots, reads active kernel status, and isolates revoked tunnel IPs.
type GatewayTransport interface {
	SnapshotDigest(snapshot accessmodel.PolicySnapshot) (string, error)
	ApplyPolicy(ctx context.Context, snapshot accessmodel.PolicySnapshot) (gwmodel.PolicyStatus, error)
	ReadPolicy(ctx context.Context) (gwmodel.PolicyStatus, error)
	Isolate(ctx context.Context, version uint64, addresses []netip.Addr) (gwmodel.PolicyStatus, error)
}
