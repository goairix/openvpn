// Package repository defines persistence contracts for sessions, MFA state, and auth settings.
package repository

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// SessionRepository persists authenticated web sessions independently of desired_policies.
type SessionRepository interface {
	Save(ctx context.Context, record authmodel.SessionRecord, maxPerUser int) error
	Get(ctx context.Context, tokenHash string) (authmodel.SessionRecord, bool, error)
	Delete(ctx context.Context, tokenHash string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	RotateUserSession(ctx context.Context, userID string, replacement authmodel.SessionRecord) error
	PurgeExpired(ctx context.Context, now time.Time) error
}
