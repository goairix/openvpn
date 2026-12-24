package repository

import (
	"context"
	"time"

	"github.com/goairix/openvpn/internal/domain/access/model"
)

// GrantRepository manages resource grants and provides read-only views for policy simulation.
type GrantRepository interface {
	SubjectExists(ctx context.Context, kind model.SubjectKind, subjectID string) (bool, error)
	Upsert(ctx context.Context, grant model.Grant) error
	Remove(ctx context.Context, grant model.Grant) error
	RemoveByResource(ctx context.Context, resourceID string) error
	ReplaceUserGrants(ctx context.Context, userID string, resourceIDs []string, now time.Time) error
	CountExpiredBefore(ctx context.Context, now time.Time) (int, error)
	ExpireBefore(ctx context.Context, now time.Time) (int, error)
	LoadSimulationContext(ctx context.Context) (model.SimulationContext, error)
}
