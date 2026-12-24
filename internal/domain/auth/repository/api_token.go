package repository

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// APITokenRepository manages durable hashed Service Account and Personal Sync API tokens.
type APITokenRepository interface {
	Create(ctx context.Context, tok authmodel.APIToken) error
	ListByKind(ctx context.Context, kind authmodel.APITokenKind, ownerUserID string) ([]authmodel.APIToken, error)
	GetByID(ctx context.Context, id string) (authmodel.APIToken, bool, error)
	LookupByHash(ctx context.Context, tokenHash string) (authmodel.APIToken, bool, error)
	RotateHash(ctx context.Context, id, newPrefix, newHash string) error
	Revoke(ctx context.Context, id string, revokedAt time.Time) error
	TouchUsage(ctx context.Context, id string, usedAt time.Time, ip string) error
	CountActivePersonal(ctx context.Context, ownerUserID string, now time.Time) (int, error)
}
