package statedoc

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

// MFARecord stores one user's TOTP enrollment and replay state outside domain.State
// so 2FA logins never bump desired_policies.version.
type MFARecord struct {
	UserID           string
	Enabled          bool
	EncryptedSecret  string
	PendingSecret    string
	PendingExpiresAt time.Time
	RecoveryHashes   []string
	LastUsedStep     int64
	UpdatedAt        time.Time
}

// MFAChallenge is a short-lived single-use login challenge awaiting TOTP or recovery verification.
type MFAChallenge struct {
	TokenHash string
	UserID    string
	Realm     string
	ClientIP  string
	Attempts  int
	ExpiresAt time.Time
	CreatedAt time.Time
}

// MFAStore persists user 2FA enrollment, atomic step replay guards, and login challenges.
type MFAStore interface {
	GetUserMFA(ctx context.Context, userID string) (MFARecord, bool, error)
	SetPendingMFA(ctx context.Context, userID, encryptedPendingSecret string, expiresAt, now time.Time) error
	ActivateMFA(ctx context.Context, userID, encryptedSecret string, recoveryHashes []string, initialStep int64, now time.Time) error
	VerifyAndConsumeTOTP(ctx context.Context, userID string, matchedStep int64, now time.Time) (bool, error)
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time) (bool, error)
	UpdateRecoveryHashes(ctx context.Context, userID string, recoveryHashes []string, now time.Time) error
	DeleteUserMFA(ctx context.Context, userID string) error
	SaveMFAChallenge(ctx context.Context, challenge MFAChallenge) error
	GetMFAChallenge(ctx context.Context, tokenHash string) (MFAChallenge, bool, error)
	IncrementMFAChallengeAttempts(ctx context.Context, tokenHash string, maxAttempts int) (exceeded bool, err error)
	ConsumeMFAChallenge(ctx context.Context, tokenHash string) (MFAChallenge, bool, error)
	DeleteUserMFAChallenges(ctx context.Context, userID string) error
	PurgeExpiredMFAChallenges(ctx context.Context, now time.Time) error
}

// SessionHistoryRecord records one observed user VPN session lifecycle and traffic summary.
type SessionHistoryRecord struct {
	ID              int64
	SessionKey      string
	Protocol        VPNProtocol
	DeviceID        string
	UserID          string
	Username        string
	DeviceName      string
	TunnelIP        string
	RemoteAddr      string
	ConnectedAt     time.Time
	LastSeenAt      time.Time
	DisconnectedAt  *time.Time `json:",omitempty"`
	DurationSeconds int64
	BytesRx         uint64
	BytesTx         uint64
}

// SessionHistoryFilter selects historical VPN sessions by protocol, user, time range, and page window.
type SessionHistoryFilter struct {
	Protocol string
	UserID   string
	From     time.Time
	To       time.Time
	Limit    int
	Offset   int
}

// SessionHistoryStore persists and queries user VPN session history.
type SessionHistoryStore interface {
	UpsertSessionHistory(ctx context.Context, record SessionHistoryRecord) error
	CloseSessionHistory(ctx context.Context, sessionKey string, disconnectedAt time.Time, durationSeconds int64, bytesRx, bytesTx uint64) error
	CloseStaleOpenSessions(ctx context.Context, protocol VPNProtocol, activeKeys []string) error
	QuerySessionHistory(ctx context.Context, filter SessionHistoryFilter) ([]SessionHistoryRecord, int, error)
	PurgeOldSessionHistory(ctx context.Context, cutoff time.Time) (int64, error)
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
