package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/observability/model"
)

// AnomalyRepository persists security anomaly events and behavioral detection policy.
type AnomalyRepository interface {
	InsertAnomaly(ctx context.Context, ev model.AnomalyEvent) error
	HasRecentAnomaly(ctx context.Context, ruleKind, userID, deviceID string, since time.Time) (bool, error)
	GetAnomaly(ctx context.Context, id string) (model.AnomalyEvent, bool, error)
	QueryAnomalies(ctx context.Context, filter model.AnomalyFilter) (model.AnomalyPage, error)
	ResolveAnomaly(ctx context.Context, id, status, actor, comment string, resolvedAt time.Time) error
	QueryRecentDeniedFlows(ctx context.Context, since time.Time) ([]model.FlowLogRecord, error)
	ReadAnomalyPolicy(ctx context.Context) (model.AnomalyPolicy, error)
	SaveAnomalyPolicy(ctx context.Context, policy model.AnomalyPolicy) error
}
