package auth

import (
	"context"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// MFARepository adapts domain.MFAStore to domain/auth/repository.MFARepository.
type MFARepository struct {
	store domain.MFAStore
}

var _ authrepo.MFARepository = (*MFARepository)(nil)

// NewMFARepository wraps a domain.MFAStore (returns nil when store is nil).
func NewMFARepository(store domain.MFAStore) *MFARepository {
	if store == nil {
		return nil
	}
	return &MFARepository{store: store}
}

func (r *MFARepository) GetUserMFA(ctx context.Context, userID string) (authmodel.MFARecord, bool, error) {
	rec, found, err := r.store.GetUserMFA(ctx, userID)
	if err != nil || !found {
		return authmodel.MFARecord{}, found, err
	}
	return authmodel.MFARecord{
		UserID:           rec.UserID,
		Enabled:          rec.Enabled,
		EncryptedSecret:  rec.EncryptedSecret,
		PendingSecret:    rec.PendingSecret,
		PendingExpiresAt: rec.PendingExpiresAt,
		RecoveryHashes:   rec.RecoveryHashes,
		LastUsedStep:     rec.LastUsedStep,
		UpdatedAt:        rec.UpdatedAt,
	}, true, nil
}

func (r *MFARepository) SetPendingMFA(ctx context.Context, userID, encryptedPendingSecret string, expiresAt, now time.Time) error {
	return r.store.SetPendingMFA(ctx, userID, encryptedPendingSecret, expiresAt, now)
}

func (r *MFARepository) ActivateMFA(ctx context.Context, userID, encryptedSecret string, recoveryHashes []string, initialStep int64, now time.Time) error {
	return r.store.ActivateMFA(ctx, userID, encryptedSecret, recoveryHashes, initialStep, now)
}

func (r *MFARepository) VerifyAndConsumeTOTP(ctx context.Context, userID string, matchedStep int64, now time.Time) (bool, error) {
	return r.store.VerifyAndConsumeTOTP(ctx, userID, matchedStep, now)
}

func (r *MFARepository) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time) (bool, error) {
	return r.store.ConsumeRecoveryCode(ctx, userID, codeHash, now)
}

func (r *MFARepository) UpdateRecoveryHashes(ctx context.Context, userID string, recoveryHashes []string, now time.Time) error {
	return r.store.UpdateRecoveryHashes(ctx, userID, recoveryHashes, now)
}

func (r *MFARepository) DeleteUserMFA(ctx context.Context, userID string) error {
	return r.store.DeleteUserMFA(ctx, userID)
}

func (r *MFARepository) SaveChallenge(ctx context.Context, challenge authmodel.MFAChallenge) error {
	return r.store.SaveMFAChallenge(ctx, domain.MFAChallenge{
		TokenHash: challenge.TokenHash,
		UserID:    challenge.UserID,
		Realm:     string(challenge.Realm),
		ClientIP:  challenge.ClientIP,
		Attempts:  challenge.Attempts,
		ExpiresAt: challenge.ExpiresAt,
		CreatedAt: challenge.CreatedAt,
	})
}

func (r *MFARepository) GetChallenge(ctx context.Context, tokenHash string) (authmodel.MFAChallenge, bool, error) {
	ch, found, err := r.store.GetMFAChallenge(ctx, tokenHash)
	if err != nil || !found {
		return authmodel.MFAChallenge{}, found, err
	}
	return authmodel.MFAChallenge{
		TokenHash: ch.TokenHash,
		UserID:    ch.UserID,
		Realm:     authmodel.SessionRealm(ch.Realm),
		ClientIP:  ch.ClientIP,
		Attempts:  ch.Attempts,
		ExpiresAt: ch.ExpiresAt,
		CreatedAt: ch.CreatedAt,
	}, true, nil
}

func (r *MFARepository) IncrementChallengeAttempts(ctx context.Context, tokenHash string, maxAttempts int) (bool, error) {
	return r.store.IncrementMFAChallengeAttempts(ctx, tokenHash, maxAttempts)
}

func (r *MFARepository) ConsumeChallenge(ctx context.Context, tokenHash string) (authmodel.MFAChallenge, bool, error) {
	ch, found, err := r.store.ConsumeMFAChallenge(ctx, tokenHash)
	if err != nil || !found {
		return authmodel.MFAChallenge{}, found, err
	}
	return authmodel.MFAChallenge{
		TokenHash: ch.TokenHash,
		UserID:    ch.UserID,
		Realm:     authmodel.SessionRealm(ch.Realm),
		ClientIP:  ch.ClientIP,
		Attempts:  ch.Attempts,
		ExpiresAt: ch.ExpiresAt,
		CreatedAt: ch.CreatedAt,
	}, true, nil
}

func (r *MFARepository) DeleteUserChallenges(ctx context.Context, userID string) error {
	return r.store.DeleteUserMFAChallenges(ctx, userID)
}

func (r *MFARepository) PurgeExpiredChallenges(ctx context.Context, now time.Time) error {
	return r.store.PurgeExpiredMFAChallenges(ctx, now)
}
