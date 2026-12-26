package repository

import (
	"context"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// EdgeTunnelRepository persists outbound reverse tunnel connectors, tunnel services, and edge access logs.
type EdgeTunnelRepository interface {
	ListConnectors(ctx context.Context) ([]netmodel.EdgeConnector, error)
	GetConnector(ctx context.Context, id string) (netmodel.EdgeConnector, bool, error)
	LookupConnectorByTokenHash(ctx context.Context, tokenHash string) (netmodel.EdgeConnector, bool, error)
	SaveConnector(ctx context.Context, conn netmodel.EdgeConnector) error
	RotateConnectorToken(ctx context.Context, id, tokenPrefix, tokenHash string, now time.Time) error
	TouchConnectorTelemetry(ctx context.Context, id, remoteIP, version string, seenAt time.Time) error
	DeleteConnector(ctx context.Context, id string) error

	ListTunnelServices(ctx context.Context) ([]netmodel.TunnelService, error)
	GetTunnelService(ctx context.Context, id string) (netmodel.TunnelService, bool, error)
	FindTunnelServiceByPublicHost(ctx context.Context, publicHost string) (netmodel.TunnelService, bool, error)
	SaveTunnelService(ctx context.Context, svc netmodel.TunnelService) error
	DeleteTunnelService(ctx context.Context, id string) error

	InsertEdgeAccessLog(ctx context.Context, rec netmodel.EdgeAccessLog) error
	ListEdgeAccessLogs(ctx context.Context, filter netmodel.EdgeAccessLogFilter) ([]netmodel.EdgeAccessLog, error)
	PurgeEdgeAccessLogs(ctx context.Context, before time.Time) error
}
