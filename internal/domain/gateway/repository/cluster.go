package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/gateway/model"
)

// ClusterRepository persists gateway groups, registered gateways, per-gateway publish states, and management PKI.
type ClusterRepository interface {
	EnsureDefaultCluster(ctx context.Context, localSocket string, now time.Time) error

	ListGroups(ctx context.Context) ([]model.GatewayGroup, error)
	GetGroup(ctx context.Context, id string) (model.GatewayGroup, bool, error)
	UpsertGroup(ctx context.Context, g model.GatewayGroup) error
	DeleteGroup(ctx context.Context, id string) error
	GroupHasReferences(ctx context.Context, groupID string) (bool, error)

	ListGateways(ctx context.Context) ([]model.GatewayNode, error)
	GetGateway(ctx context.Context, id string) (model.GatewayNode, bool, error)
	UpsertGateway(ctx context.Context, gw model.GatewayNode) error
	DeleteGateway(ctx context.Context, id string) error
	UpdateGatewayHealth(ctx context.Context, id, status, lastErr string, seenAt time.Time) error

	ListPublishStates(ctx context.Context) ([]model.GatewayPublishState, error)
	UpsertPublishState(ctx context.Context, st model.GatewayPublishState) error

	ReadManagementPKI(ctx context.Context) (*model.ManagementPKIRecord, error)
	SaveManagementPKI(ctx context.Context, rec model.ManagementPKIRecord) error
}
