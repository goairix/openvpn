package model

import "time"

// AccessRequestStatus represents the lifecycle state of a JIT self-service access request.
type AccessRequestStatus string

const (
	RequestPending   AccessRequestStatus = "pending"
	RequestApproved  AccessRequestStatus = "approved"
	RequestRejected  AccessRequestStatus = "rejected"
	RequestCancelled AccessRequestStatus = "cancelled"
	RequestExpired   AccessRequestStatus = "expired"
)

const (
	// MaxPendingRequestsPerUser limits open JIT requests per requester to prevent spam.
	MaxPendingRequestsPerUser = 10
	// MinJITDurationMinutes bounds minimum requested access duration (15 minutes).
	MinJITDurationMinutes = 15
	// DefaultRequestExpiryWindow automatically expires unattended pending requests after 72 hours.
	DefaultRequestExpiryWindow = 72 * time.Hour
)

// AccessRequest is one persisted JIT access request workflow record.
type AccessRequest struct {
	ID                string
	RequesterID       string
	RequesterUsername string
	TargetKind        TargetKind
	TargetID          string
	TargetName        string
	DurationMinutes   int
	Reason            string
	Status            AccessRequestStatus
	ReviewerID        string `json:",omitempty"`
	ReviewerUsername  string `json:",omitempty"`
	ReviewComment     string `json:",omitempty"`
	GrantedExpiresAt  string `json:",omitempty"`
	RequestExpiresAt  string
	GatewayID         string
	CreatedAt         string
	UpdatedAt         string
	ReviewedAt        string `json:",omitempty"`
}

// TargetRef identifies one resource or resource group target.
type TargetRef struct {
	Kind TargetKind
	ID   string
}

// AccessRequestFilter filters paginated access request queries.
type AccessRequestFilter struct {
	Status      AccessRequestStatus
	RequesterID string
	TargetKind  TargetKind
	TargetID    string
	Targets     []TargetRef // when non-nil, restricts results strictly to these targets (Owner scope)
	Page        int
	PageSize    int
}

// AccessRequestPage is a paginated list of JIT access requests.
type AccessRequestPage struct {
	Items    []AccessRequest
	Total    int
	Page     int
	PageSize int
}

// RequestableItem is a strictly redacted catalog entry exposed to regular users in /api/me/requestable.
// It intentionally omits all IPv4 addresses, CIDRs, port rules, and access node topology.
type RequestableItem struct {
	TargetKind        TargetKind
	TargetID          string
	Name              string
	Description       string   `json:",omitempty"`
	Tags              []string `json:",omitempty"`
	MaxGrantTTLHours  int
	RequireStepUp     bool
	AlreadyAuthorized bool
	CurrentExpiresAt  *time.Time `json:",omitempty"`
}

// RequestCatalogTarget is the read-only governance view of one resource or group used by JIT validation.
type RequestCatalogTarget struct {
	Kind             TargetKind
	ID               string
	Name             string
	Description      string
	Tags             []string
	OwnerIDs         []string
	Requestable      bool
	MaxGrantTTLHours int
	RequireStepUp    bool
}

// RequestCatalogUser is the minimal user lifecycle view needed to validate requesters.
type RequestCatalogUser struct {
	ID             string
	Username       string
	DisplayName    string
	Enabled        bool
	SourceDisabled bool
	Deleted        bool
}

// RequestCatalog holds the read-only snapshot needed by AccessRequestService without coupling to statedoc.
type RequestCatalog struct {
	Users           map[string]RequestCatalogUser
	DepartmentNames map[string]string
	GroupNames      map[string]string
	Targets         map[TargetRef]RequestCatalogTarget
	Grants          []Grant
}
