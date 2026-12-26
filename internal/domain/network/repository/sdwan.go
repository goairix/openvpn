package repository

import (
	"context"
	"time"

	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
)

// SDWANRepository persists link quality telemetry samples and smart failover audit events.
type SDWANRepository interface {
	InsertLinkQualitySamples(ctx context.Context, samples []netmodel.LinkQualitySample) error
	ListRecentLinkQuality(ctx context.Context, gatewayID, targetKind string, limit int) ([]netmodel.LinkQualitySample, error)
	PurgeLinkQualitySamples(ctx context.Context, before time.Time) error

	InsertFailoverEvent(ctx context.Context, ev netmodel.LinkFailoverEvent) error
	ListFailoverEvents(ctx context.Context, limit int) ([]netmodel.LinkFailoverEvent, error)
}
