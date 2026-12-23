package domain

import (
	"context"
	"time"
)

// SessionRecord stores a hashed login session independent of process memory.
// TokenHash holds the SHA-256 hex digest of the cookie token; raw tokens are never persisted.
type SessionRecord struct {
	TokenHash    string
	Realm        string
	UserID       string
	PasswordHash string
	CSRF         string
	ExpiresAt    time.Time
	CreatedAt    time.Time
}

// SessionStore persists authenticated web sessions across process restarts.
type SessionStore interface {
	SaveSession(ctx context.Context, record SessionRecord, maxPerUser int) error
	GetSession(ctx context.Context, tokenHash string) (SessionRecord, bool, error)
	DeleteSession(ctx context.Context, tokenHash string) error
	DeleteUserSessions(ctx context.Context, userID string) error
	// RotateUserSession atomically removes all existing sessions for userID and persists replacement.
	RotateUserSession(ctx context.Context, userID string, replacement SessionRecord) error
	PurgeExpiredSessions(ctx context.Context, now time.Time) error
}

// AuditFilter selects audit events by actor, action prefix, UTC time range, and pagination window.
type AuditFilter struct {
	Actor        string
	ActionPrefix string
	From         time.Time
	To           time.Time
	Limit        int
	Offset       int
}

// Repository persists a state change, its policy snapshot and audit event atomically.
type Repository interface {
	State(context.Context) (State, error)
	Latest(context.Context) (Snapshot, error)
	Policy(context.Context, uint64) (Snapshot, error)
	Audit(context.Context) ([]Event, error)
	Record(context.Context, string, string) error
	Commit(context.Context, string, string, func(*State, uint64) (Snapshot, error)) error
}
