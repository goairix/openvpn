package model

// ReviewScopeKind selects which active grants are snapshotted into a periodic review campaign.
type ReviewScopeKind string

const (
	ReviewScopeAllPermanent ReviewScopeKind = "all_permanent"
	ReviewScopeAll          ReviewScopeKind = "all"
	ReviewScopeResource     ReviewScopeKind = "resource"
	ReviewScopeGroup        ReviewScopeKind = "group"
	ReviewScopeDepartment   ReviewScopeKind = "department"
)

// ReviewCampaignStatus represents the lifecycle state of an access recertification campaign.
type ReviewCampaignStatus string

const (
	ReviewCampaignOpen      ReviewCampaignStatus = "open"
	ReviewCampaignCompleted ReviewCampaignStatus = "completed"
	ReviewCampaignCancelled ReviewCampaignStatus = "cancelled"
)

// ReviewDecision is the reviewer's outcome for one snapshotted grant.
type ReviewDecision string

const (
	ReviewDecisionPending ReviewDecision = "pending"
	ReviewDecisionKeep    ReviewDecision = "keep"
	ReviewDecisionRevoke  ReviewDecision = "revoke"
	ReviewDecisionSetTTL  ReviewDecision = "set_ttl"
)

// ReviewCampaign is one periodic compliance access review campaign.
type ReviewCampaign struct {
	ID                  string
	Name                string
	ScopeKind           ReviewScopeKind
	ScopeID             string `json:",omitempty"`
	Status              ReviewCampaignStatus
	DueAt               string
	AutoRevokeOnOverdue bool
	GatewayID           string
	CreatedBy           string
	CreatedAt           string
	CompletedAt         string `json:",omitempty"`
	// Progress counters populated on read queries.
	TotalItems   int
	PendingItems int
	KeptItems    int
	RevokedItems int
	SetTTLItems  int
}

// ReviewItem is one grant entry snapshotted inside a ReviewCampaign.
type ReviewItem struct {
	ID                string
	CampaignID        string
	SubjectKind       SubjectKind
	SubjectID         string
	SubjectName       string
	TargetKind        TargetKind
	TargetID          string
	TargetName        string
	OriginalExpiresAt string `json:",omitempty"`
	ReviewerID        string `json:",omitempty"`
	Decision          ReviewDecision
	NewExpiresAt      string `json:",omitempty"`
	Comment           string `json:",omitempty"`
	DecidedBy         string `json:",omitempty"`
	DecidedAt         string `json:",omitempty"`
	AppliedAt         string `json:",omitempty"`
}

// ReviewCampaignDetail bundles a campaign and all its review items.
type ReviewCampaignDetail struct {
	Campaign ReviewCampaign
	Items    []ReviewItem
}
