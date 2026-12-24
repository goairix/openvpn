package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// AccessRequestRepository persists and atomically transitions JIT access requests.
type AccessRequestRepository interface {
	Create(ctx context.Context, req model.AccessRequest) error
	GetByID(ctx context.Context, id string) (model.AccessRequest, bool, error)
	List(ctx context.Context, filter model.AccessRequestFilter) (model.AccessRequestPage, error)
	CountPendingByRequester(ctx context.Context, requesterID string) (int, error)
	HasPendingForTarget(ctx context.Context, requesterID string, kind model.TargetKind, targetID string) (bool, error)
	CancelCAS(ctx context.Context, id, requesterID string, updatedAt time.Time) (bool, error)
	DecideCAS(
		ctx context.Context,
		id string,
		status model.AccessRequestStatus,
		reviewerID, reviewerUsername, comment, grantedExpiresAt string,
		now time.Time,
	) (bool, error)
	ExpirePendingBefore(ctx context.Context, now time.Time) (int, error)
}

// RequestCatalogRepository provides read-only target/owner/grant metadata for JIT request validation.
type RequestCatalogRepository interface {
	LoadRequestCatalog(ctx context.Context) (model.RequestCatalog, error)
}
