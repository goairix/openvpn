package auth

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

// StepUpRepository adapts Store's stepup_grants persistence to auth/repository.StepUpRepository.
type StepUpRepository struct {
	db *store.Store
}

var _ authrepo.StepUpRepository = (*StepUpRepository)(nil)

// NewStepUpRepository constructs a StepUpRepository.
func NewStepUpRepository(db *store.Store) *StepUpRepository {
	return &StepUpRepository{db: db}
}

func (r *StepUpRepository) Create(ctx context.Context, grant authmodel.StepUpGrant) error {
	return r.db.CreateStepUpGrant(ctx, grant)
}

func (r *StepUpRepository) ActiveByUser(ctx context.Context, userID string, now time.Time) (authmodel.StepUpGrant, bool, error) {
	return r.db.ActiveStepUpByUser(ctx, userID, now)
}

func (r *StepUpRepository) ActiveMap(ctx context.Context, now time.Time) (map[string]time.Time, error) {
	return r.db.ActiveStepUpMap(ctx, now)
}

func (r *StepUpRepository) RevokeByUser(ctx context.Context, userID, revokedBy string, now time.Time) error {
	return r.db.RevokeStepUpByUser(ctx, userID, revokedBy, now)
}

func (r *StepUpRepository) PurgeExpiredBefore(ctx context.Context, before time.Time) error {
	return r.db.PurgeExpiredStepUpBefore(ctx, before)
}
