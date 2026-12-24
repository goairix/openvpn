package repository

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// StepUpRepository persists active data-plane re-authentication passes in stepup_grants.
type StepUpRepository interface {
	Create(ctx context.Context, grant authmodel.StepUpGrant) error
	ActiveByUser(ctx context.Context, userID string, now time.Time) (authmodel.StepUpGrant, bool, error)
	ActiveMap(ctx context.Context, now time.Time) (map[string]time.Time, error)
	RevokeByUser(ctx context.Context, userID, revokedBy string, now time.Time) error
	PurgeExpiredBefore(ctx context.Context, before time.Time) error
}
