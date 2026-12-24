package repository

import (
	"context"
	"time"

	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
)

// DNSLogRepository persists gateway DNS proxy configuration and aggregated DNS query audit logs.
type DNSLogRepository interface {
	ReadDNSProxyConfig(ctx context.Context) (obsmodel.DNSProxyConfig, error)
	SaveDNSProxyConfig(ctx context.Context, cfg obsmodel.DNSProxyConfig) error
	UpsertDNSLogs(ctx context.Context, records []obsmodel.DNSQueryLogRecord) error
	QueryDNSLogs(ctx context.Context, filter obsmodel.DNSQueryLogFilter) (obsmodel.DNSQueryLogPage, error)
	PurgeOldDNSLogs(ctx context.Context, before time.Time) error
	DeviceOwnersByTunnelIP(ctx context.Context) (map[string]obsmodel.FlowDeviceOwner, error)
}
