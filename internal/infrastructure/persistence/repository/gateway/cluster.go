package gateway

import (
	"context"
	"errors"
	"time"

	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	gwrepo "github.com/goairix/openvpn/internal/domain/gateway/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/uow"
)

// ClusterRepository combines SQL gateway tables with statedoc ManagementPKI and resource reference checks.
type ClusterRepository struct {
	db        *store.Store
	committer *uow.PolicyCommitter
}

var _ gwrepo.ClusterRepository = (*ClusterRepository)(nil)

// NewClusterRepository constructs a ClusterRepository.
func NewClusterRepository(db *store.Store, committer *uow.PolicyCommitter) *ClusterRepository {
	return &ClusterRepository{db: db, committer: committer}
}

func (r *ClusterRepository) EnsureDefaultCluster(ctx context.Context, localSocket string, now time.Time) error {
	return r.db.EnsureDefaultCluster(ctx, localSocket, now)
}

func (r *ClusterRepository) ListGroups(ctx context.Context) ([]gwmodel.GatewayGroup, error) {
	return r.db.ListGatewayGroups(ctx)
}

func (r *ClusterRepository) GetGroup(ctx context.Context, id string) (gwmodel.GatewayGroup, bool, error) {
	return r.db.GetGatewayGroup(ctx, id)
}

func (r *ClusterRepository) UpsertGroup(ctx context.Context, g gwmodel.GatewayGroup) error {
	return r.db.UpsertGatewayGroup(ctx, g)
}

func (r *ClusterRepository) DeleteGroup(ctx context.Context, id string) error {
	return r.db.DeleteGatewayGroup(ctx, id)
}

func (r *ClusterRepository) GroupHasReferences(ctx context.Context, groupID string) (bool, error) {
	n, err := r.db.CountGatewaysInGroup(ctx, groupID)
	if err != nil || n > 0 {
		return n > 0, err
	}
	state, err := r.committer.ReadState(ctx)
	if err != nil {
		return false, err
	}
	for _, meta := range state.ResourceMetadata {
		if meta.GatewayGroupID == groupID {
			return true, nil
		}
	}
	for _, rg := range state.ResourceGroups {
		if rg.GatewayGroupID == groupID {
			return true, nil
		}
	}
	return false, nil
}

func (r *ClusterRepository) ListGateways(ctx context.Context) ([]gwmodel.GatewayNode, error) {
	return r.db.ListGateways(ctx)
}

func (r *ClusterRepository) GetGateway(ctx context.Context, id string) (gwmodel.GatewayNode, bool, error) {
	return r.db.GetGateway(ctx, id)
}

func (r *ClusterRepository) UpsertGateway(ctx context.Context, gw gwmodel.GatewayNode) error {
	return r.db.UpsertGateway(ctx, gw)
}

func (r *ClusterRepository) DeleteGateway(ctx context.Context, id string) error {
	return r.db.DeleteGateway(ctx, id)
}

func (r *ClusterRepository) UpdateGatewayHealth(ctx context.Context, id, status, lastErr string, seenAt time.Time) error {
	return r.db.UpdateGatewayHealth(ctx, id, status, lastErr, seenAt)
}

func (r *ClusterRepository) ListPublishStates(ctx context.Context) ([]gwmodel.GatewayPublishState, error) {
	return r.db.ListGatewayPublishStates(ctx)
}

func (r *ClusterRepository) UpsertPublishState(ctx context.Context, st gwmodel.GatewayPublishState) error {
	return r.db.UpsertGatewayPublishState(ctx, st)
}

func (r *ClusterRepository) ReadManagementPKI(ctx context.Context) (*gwmodel.ManagementPKIRecord, error) {
	state, err := r.committer.ReadState(ctx)
	if err != nil || state.ManagementPKI == nil {
		return nil, err
	}
	p := state.ManagementPKI
	return &gwmodel.ManagementPKIRecord{
		CACertPEM:          p.CACertPEM,
		EncryptedCAKey:     p.EncryptedCAKey,
		ClientCertPEM:      p.ClientCertPEM,
		EncryptedClientKey: p.EncryptedClientKey,
	}, nil
}

func (r *ClusterRepository) SaveManagementPKI(ctx context.Context, rec gwmodel.ManagementPKIRecord) error {
	state, ok := uow.StateFromContext(ctx)
	if !ok {
		return errors.New("ClusterRepository.SaveManagementPKI must be called inside WithinPolicyTx")
	}
	state.ManagementPKI = &domain.ManagementPKI{
		CACertPEM:          rec.CACertPEM,
		EncryptedCAKey:     rec.EncryptedCAKey,
		ClientCertPEM:      rec.ClientCertPEM,
		EncryptedClientKey: rec.EncryptedClientKey,
	}
	return nil
}
