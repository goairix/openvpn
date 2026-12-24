// Package repository defines persistence contracts for VPN users, passwords, and directory state.
package repository

import (
	"context"

	"github.com/goairix/openvpn/internal/domain/identity/model"
)

// UserRepository persists VPN users, local password hashes, and account deletion side-effects.
type UserRepository interface {
	AccessVersion(ctx context.Context) (int, error)
	SetAccessVersion(ctx context.Context, version int) error
	ListUsers(ctx context.Context) ([]model.User, error)
	FindByID(ctx context.Context, id string) (model.User, bool, error)
	PasswordHashes(ctx context.Context) (map[string]string, error)
	PasswordHash(ctx context.Context, userID string) (string, error)
	SetPasswordHash(ctx context.Context, userID, hash string) error
	SaveUser(ctx context.Context, user model.User) error
	SaveUsers(ctx context.Context, users []model.User) error
	RemoveDeletedLocalUser(ctx context.Context, userID string) error
	HasUnrevokedDevices(ctx context.Context, userID string) (bool, error)
	DisableUserDevices(ctx context.Context, userID string) error
	ListPendingRevocationDeviceIDs(ctx context.Context, userID string) ([]string, error)
	ListUnrevokedDeviceIDs(ctx context.Context, userID string) ([]string, error)
	DeleteUserArtifacts(ctx context.Context, userID string) error
	Membership(ctx context.Context, userID string) (model.Membership, error)
}
