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

// PlatformOverviewSource collects RBAC-clipped platform service health and policy summaries.
type PlatformOverviewSource interface {
	ReadPlatformOverview(ctx context.Context, actor idmodel.User, canPublish bool) (obsmodel.PlatformOverviewSnapshot, error)
}
