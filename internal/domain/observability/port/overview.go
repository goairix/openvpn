package port

import (
	"context"

	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// HostMetricsReader collects host, process, resource, and network interface telemetry.
type HostMetricsReader interface {
	Read(ctx context.Context) (obsmodel.HostSnapshot, error)
}

// GatewayNetMetricsReader collects live network throughput and interfaces from the gateway data-plane namespace.
type GatewayNetMetricsReader interface {
	ReadGatewayNetwork(ctx context.Context) (obsmodel.GatewayNetworkOverlay, error)
}

// PlatformOverviewSource collects RBAC-clipped platform service health and policy summaries.
type PlatformOverviewSource interface {
	ReadPlatformOverview(ctx context.Context, actor idmodel.User, canPublish bool) (obsmodel.PlatformOverviewSnapshot, error)
}
