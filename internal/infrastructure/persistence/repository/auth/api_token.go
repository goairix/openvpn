package auth

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

// APITokenRepository adapts *store.Store to domain/auth/repository.APITokenRepository.
type APITokenRepository struct {
	db *store.Store
}

var _ authrepo.APITokenRepository = (*APITokenRepository)(nil)

// NewAPITokenRepository constructs an APITokenRepository.
func NewAPITokenRepository(db *store.Store) *APITokenRepository {
	return &APITokenRepository{db: db}
}

func (r *APITokenRepository) Create(ctx context.Context, tok authmodel.APIToken) error {
	return r.db.CreateAPIToken(ctx, tok)
}

func (r *APITokenRepository) ListByKind(ctx context.Context, kind authmodel.APITokenKind, ownerUserID string) ([]authmodel.APIToken, error) {
	return r.db.ListAPITokensByKind(ctx, kind, ownerUserID)
}

func (r *APITokenRepository) GetByID(ctx context.Context, id string) (authmodel.APIToken, bool, error) {
	return r.db.GetAPITokenByID(ctx, id)
}

func (r *APITokenRepository) LookupByHash(ctx context.Context, tokenHash string) (authmodel.APIToken, bool, error) {
	return r.db.LookupAPITokenByHash(ctx, tokenHash)
}

func (r *APITokenRepository) RotateHash(ctx context.Context, id, newPrefix, newHash string) error {
	return r.db.RotateAPITokenHash(ctx, id, newPrefix, newHash)
}

func (r *APITokenRepository) Revoke(ctx context.Context, id string, revokedAt time.Time) error {
	return r.db.RevokeAPIToken(ctx, id, revokedAt)
}

func (r *APITokenRepository) TouchUsage(ctx context.Context, id string, usedAt time.Time, ip string) error {
	return r.db.TouchAPITokenUsage(ctx, id, usedAt, ip)
}

func (r *APITokenRepository) CountActivePersonal(ctx context.Context, ownerUserID string, now time.Time) (int, error) {
	return r.db.CountActivePersonalAPITokens(ctx, ownerUserID, now)
}
