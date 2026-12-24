package auth

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	"github.com/goairix/openvpn/internal/infrastructure/persistence/store"
)

// WebAuthnRepository adapts *store.Store to domain/auth/repository.WebAuthnRepository.
type WebAuthnRepository struct {
	db *store.Store
}

var _ authrepo.WebAuthnRepository = (*WebAuthnRepository)(nil)

// NewWebAuthnRepository constructs a WebAuthnRepository.
func NewWebAuthnRepository(db *store.Store) *WebAuthnRepository {
	return &WebAuthnRepository{db: db}
}

func (r *WebAuthnRepository) Create(ctx context.Context, cred authmodel.WebAuthnCredential) error {
	return r.db.CreateWebAuthnCredential(ctx, cred)
}

func (r *WebAuthnRepository) ListByUser(ctx context.Context, userID string) ([]authmodel.WebAuthnCredential, error) {
	return r.db.ListUserWebAuthnCredentials(ctx, userID)
}

func (r *WebAuthnRepository) GetByID(ctx context.Context, id string) (authmodel.WebAuthnCredential, bool, error) {
	return r.db.GetWebAuthnCredentialByID(ctx, id)
}

func (r *WebAuthnRepository) GetByCredentialID(ctx context.Context, credID string) (authmodel.WebAuthnCredential, bool, error) {
	return r.db.GetWebAuthnCredentialByCredID(ctx, credID)
}

func (r *WebAuthnRepository) UpdateSignCount(ctx context.Context, id string, signCount uint32, lastUsedAt time.Time) error {
	return r.db.UpdateWebAuthnSignCount(ctx, id, signCount, lastUsedAt)
}

func (r *WebAuthnRepository) Delete(ctx context.Context, id string) error {
	return r.db.DeleteWebAuthnCredential(ctx, id)
}

func (r *WebAuthnRepository) CountAll(ctx context.Context) (int, error) {
	return r.db.CountAllWebAuthnCredentials(ctx)
}
