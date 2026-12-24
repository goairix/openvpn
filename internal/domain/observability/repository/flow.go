package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

// FlowLogRepository persists aggregated connection-level flow logs and flow audit settings.
type FlowLogRepository interface {
	UpsertFlowLogs(ctx context.Context, records []model.FlowLogRecord) error
	QueryFlowLogs(ctx context.Context, filter model.FlowLogFilter) (model.FlowLogPage, error)
	PurgeOldFlowLogs(ctx context.Context, before time.Time) error
	ReadFlowAuditConfig(ctx context.Context) (model.FlowAuditConfig, error)
	SaveFlowAuditConfig(ctx context.Context, cfg model.FlowAuditConfig) error
	DeviceOwnersByTunnelIP(ctx context.Context) (map[string]model.FlowDeviceOwner, error)
}
