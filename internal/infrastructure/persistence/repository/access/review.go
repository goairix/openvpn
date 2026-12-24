package access

import (
	"context"
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	accessrepo "github.com/goairix/openvpn/internal/domain/access/repository"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

// ReviewRepository adapts Store's review_campaigns/review_items persistence to domain/access/repository.ReviewRepository.
type ReviewRepository struct {
	db *store.Store
}

var _ accessrepo.ReviewRepository = (*ReviewRepository)(nil)

// NewReviewRepository constructs a ReviewRepository.
func NewReviewRepository(db *store.Store) *ReviewRepository {
	return &ReviewRepository{db: db}
}

func (r *ReviewRepository) CreateCampaignWithItems(ctx context.Context, campaign accessmodel.ReviewCampaign, items []accessmodel.ReviewItem) error {
	return r.db.CreateReviewCampaignWithItems(ctx, campaign, items)
}

func (r *ReviewRepository) ListCampaigns(ctx context.Context) ([]accessmodel.ReviewCampaign, error) {
	return r.db.ListReviewCampaigns(ctx)
}

func (r *ReviewRepository) GetCampaign(ctx context.Context, id string) (accessmodel.ReviewCampaign, bool, error) {
	return r.db.GetReviewCampaign(ctx, id)
}

func (r *ReviewRepository) ListItemsByCampaign(ctx context.Context, campaignID string) ([]accessmodel.ReviewItem, error) {
	return r.db.ListReviewItemsByCampaign(ctx, campaignID)
}

func (r *ReviewRepository) GetItem(ctx context.Context, itemID string) (accessmodel.ReviewItem, bool, error) {
	return r.db.GetReviewItem(ctx, itemID)
}

func (r *ReviewRepository) ListPendingItemsByTargets(ctx context.Context, targets []accessmodel.TargetRef) ([]accessmodel.ReviewItem, error) {
	return r.db.ListPendingReviewItemsByTargets(ctx, targets)
}

func (r *ReviewRepository) DecideItemCAS(
	ctx context.Context,
	itemID string,
	decision accessmodel.ReviewDecision,
	newExpiresAt, comment, decidedBy string,
	now time.Time,
) (bool, error) {
	return r.db.DecideReviewItemCAS(ctx, itemID, decision, newExpiresAt, comment, decidedBy, now)
}

func (r *ReviewRepository) CompleteCampaignIfDone(ctx context.Context, campaignID string, now time.Time) (bool, error) {
	return r.db.CompleteReviewCampaignIfDone(ctx, campaignID, now)
}

func (r *ReviewRepository) CancelCampaign(ctx context.Context, campaignID string, now time.Time) (bool, error) {
	return r.db.CancelReviewCampaign(ctx, campaignID, now)
}

func (r *ReviewRepository) ListOpenCampaigns(ctx context.Context) ([]accessmodel.ReviewCampaign, error) {
	return r.db.ListOpenReviewCampaigns(ctx)
}
