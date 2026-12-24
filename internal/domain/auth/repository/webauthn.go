package repository

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// WebAuthnRepository persists registered Passkeys / FIDO2 hardware security keys.
type WebAuthnRepository interface {
	Create(ctx context.Context, cred authmodel.WebAuthnCredential) error
	ListByUser(ctx context.Context, userID string) ([]authmodel.WebAuthnCredential, error)
	GetByID(ctx context.Context, id string) (authmodel.WebAuthnCredential, bool, error)
	GetByCredentialID(ctx context.Context, credID string) (authmodel.WebAuthnCredential, bool, error)
	UpdateSignCount(ctx context.Context, id string, signCount uint32, lastUsedAt time.Time) error
	Delete(ctx context.Context, id string) error
	CountAll(ctx context.Context) (int, error)
}
