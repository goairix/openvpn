package command

import (
	"time"

	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
)

// CreateReviewCampaignCommand snapshots matching active grants into a periodic compliance review campaign.
type CreateReviewCampaignCommand struct {
	Name                string
	ScopeKind           accessmodel.ReviewScopeKind
	ScopeID             string
	DueAt               time.Time
	AutoRevokeOnOverdue bool
}

// DecideReviewItemCommand records one reviewer decision on a pending review item.
type DecideReviewItemCommand struct {
	ItemID       string
	Decision     accessmodel.ReviewDecision
	NewExpiresAt *time.Time
	Comment      string
}
