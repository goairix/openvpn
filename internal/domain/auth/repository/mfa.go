package repository

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// MFARepository persists user 2FA enrollment, atomic TOTP replay guards, and login challenges.
type MFARepository interface {
	GetUserMFA(ctx context.Context, userID string) (authmodel.MFARecord, bool, error)
	SetPendingMFA(ctx context.Context, userID, encryptedPendingSecret string, expiresAt, now time.Time) error
	ActivateMFA(ctx context.Context, userID, encryptedSecret string, recoveryHashes []string, initialStep int64, now time.Time) error
	VerifyAndConsumeTOTP(ctx context.Context, userID string, matchedStep int64, now time.Time) (bool, error)
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time) (bool, error)
	UpdateRecoveryHashes(ctx context.Context, userID string, recoveryHashes []string, now time.Time) error
	DeleteUserMFA(ctx context.Context, userID string) error
	SaveChallenge(ctx context.Context, challenge authmodel.MFAChallenge) error
	GetChallenge(ctx context.Context, tokenHash string) (authmodel.MFAChallenge, bool, error)
	IncrementChallengeAttempts(ctx context.Context, tokenHash string, maxAttempts int) (exceeded bool, err error)
	ConsumeChallenge(ctx context.Context, tokenHash string) (authmodel.MFAChallenge, bool, error)
	DeleteUserChallenges(ctx context.Context, userID string) error
	PurgeExpiredChallenges(ctx context.Context, now time.Time) error
}
