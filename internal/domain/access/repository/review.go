package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// ReviewRepository persists periodic access recertification campaigns and items.
type ReviewRepository interface {
	CreateCampaignWithItems(ctx context.Context, campaign model.ReviewCampaign, items []model.ReviewItem) error
	ListCampaigns(ctx context.Context) ([]model.ReviewCampaign, error)
	GetCampaign(ctx context.Context, id string) (model.ReviewCampaign, bool, error)
	ListItemsByCampaign(ctx context.Context, campaignID string) ([]model.ReviewItem, error)
	GetItem(ctx context.Context, itemID string) (model.ReviewItem, bool, error)
	ListPendingItemsByTargets(ctx context.Context, targets []model.TargetRef) ([]model.ReviewItem, error)
	DecideItemCAS(
		ctx context.Context,
		itemID string,
		decision model.ReviewDecision,
		newExpiresAt, comment, decidedBy string,
		now time.Time,
	) (bool, error)
	CompleteCampaignIfDone(ctx context.Context, campaignID string, now time.Time) (bool, error)
	CancelCampaign(ctx context.Context, campaignID string, now time.Time) (bool, error)
	ListOpenCampaigns(ctx context.Context) ([]model.ReviewCampaign, error)
}
