package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

var _ domain.MFAStore = (*Store)(nil)

func (s *Store) GetUserMFA(ctx context.Context, userID string) (domain.MFARecord, bool, error) {
	var rec domain.MFARecord
	var pendingExpRaw, recoveryRaw, updatedRaw string
	err := s.db.QueryRowContext(ctx, s.bind(`
		SELECT user_id, enabled, encrypted_secret, pending_secret, pending_expires_at, recovery_hashes, last_used_step, updated_at
		FROM user_mfa WHERE user_id = ?
	`), userID).Scan(
		&rec.UserID,
		&rec.Enabled,
		&rec.EncryptedSecret,
		&rec.PendingSecret,
		&pendingExpRaw,
		&recoveryRaw,
		&rec.LastUsedStep,
		&updatedRaw,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.MFARecord{}, false, nil
	}
	if err != nil {
		return domain.MFARecord{}, false, err
	}
	if pendingExpRaw != "" {
		if parsed, err := parseSessionTime(pendingExpRaw); err == nil {
			rec.PendingExpiresAt = parsed
		}
	}
	if updatedRaw != "" {
		if parsed, err := parseSessionTime(updatedRaw); err == nil {
			rec.UpdatedAt = parsed
		}
	}
	if recoveryRaw != "" {
		_ = json.Unmarshal([]byte(recoveryRaw), &rec.RecoveryHashes)
	}
	return rec, true, nil
}

func (s *Store) SetPendingMFA(ctx context.Context, userID, encryptedPendingSecret string, expiresAt, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO user_mfa (user_id, enabled, encrypted_secret, pending_secret, pending_expires_at, recovery_hashes, last_used_step, updated_at)
		VALUES (?, ?, '', ?, ?, '[]', 0, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			pending_secret = excluded.pending_secret,
			pending_expires_at = excluded.pending_expires_at,
			updated_at = excluded.updated_at
	`), userID, false, encryptedPendingSecret, formatSessionTime(expiresAt), formatSessionTime(now))
	return err
}

func (s *Store) ActivateMFA(ctx context.Context, userID, encryptedSecret string, recoveryHashes []string, initialStep int64, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	encodedHashes, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.bind(`
		INSERT INTO user_mfa (user_id, enabled, encrypted_secret, pending_secret, pending_expires_at, recovery_hashes, last_used_step, updated_at)
		VALUES (?, ?, ?, '', '', ?, ?, ?)
		ON CONFLICT(user_id) DO UPDATE SET
			enabled = excluded.enabled,
			encrypted_secret = excluded.encrypted_secret,
			pending_secret = '',
			pending_expires_at = '',
			recovery_hashes = excluded.recovery_hashes,
			last_used_step = excluded.last_used_step,
			updated_at = excluded.updated_at
	`), userID, true, encryptedSecret, string(encodedHashes), initialStep, formatSessionTime(now))
	return err
}

func (s *Store) VerifyAndConsumeTOTP(ctx context.Context, userID string, matchedStep int64, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	res, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE user_mfa
		SET last_used_step = ?, updated_at = ?
		WHERE user_id = ? AND enabled = ? AND last_used_step < ?
	`), matchedStep, formatSessionTime(now), userID, true, matchedStep)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected == 1, nil
}

func (s *Store) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, now time.Time) (bool, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	query := "SELECT enabled, recovery_hashes FROM user_mfa WHERE user_id = ?"
	if s.postgres {
		query += " FOR UPDATE"
	}
	var enabled bool
	var rawHashes string
	err = tx.QueryRowContext(ctx, s.bind(query), userID).Scan(&enabled, &rawHashes)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !enabled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var hashes []string
	if err := json.Unmarshal([]byte(rawHashes), &hashes); err != nil {
		return false, err
	}
	idx := slices.Index(hashes, codeHash)
	if idx < 0 {
		return false, nil
	}
	hashes = slices.Delete(hashes, idx, idx+1)
	encoded, err := json.Marshal(hashes)
	if err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, s.bind("UPDATE user_mfa SET recovery_hashes = ?, updated_at = ? WHERE user_id = ?"),
		string(encoded), formatSessionTime(now), userID); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) UpdateRecoveryHashes(ctx context.Context, userID string, recoveryHashes []string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	encoded, err := json.Marshal(recoveryHashes)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.bind("UPDATE user_mfa SET recovery_hashes = ?, updated_at = ? WHERE user_id = ? AND enabled = ?"),
		string(encoded), formatSessionTime(now), userID, true)
	return err
}

func (s *Store) DeleteUserMFA(ctx context.Context, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.bind("DELETE FROM user_mfa WHERE user_id = ?"), userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind("DELETE FROM mfa_challenges WHERE user_id = ?"), userID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SaveMFAChallenge(ctx context.Context, challenge domain.MFAChallenge) error {
	if challenge.CreatedAt.IsZero() {
		challenge.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO mfa_challenges (token_hash, user_id, realm, client_ip, attempts, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(token_hash) DO UPDATE SET
			user_id = excluded.user_id,
			realm = excluded.realm,
			client_ip = excluded.client_ip,
			attempts = excluded.attempts,
			expires_at = excluded.expires_at,
			created_at = excluded.created_at
	`), challenge.TokenHash, challenge.UserID, challenge.Realm, challenge.ClientIP, challenge.Attempts,
		formatSessionTime(challenge.ExpiresAt), formatSessionTime(challenge.CreatedAt))
	return err
}

func (s *Store) GetMFAChallenge(ctx context.Context, tokenHash string) (domain.MFAChallenge, bool, error) {
	var ch domain.MFAChallenge
	var expiresRaw, createdRaw string
	err := s.db.QueryRowContext(ctx, s.bind(`
		SELECT token_hash, user_id, realm, client_ip, attempts, expires_at, created_at
		FROM mfa_challenges WHERE token_hash = ?
	`), tokenHash).Scan(&ch.TokenHash, &ch.UserID, &ch.Realm, &ch.ClientIP, &ch.Attempts, &expiresRaw, &createdRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.MFAChallenge{}, false, nil
	}
	if err != nil {
		return domain.MFAChallenge{}, false, err
	}
	if parsed, err := parseSessionTime(expiresRaw); err == nil {
		ch.ExpiresAt = parsed
	}
	if parsed, err := parseSessionTime(createdRaw); err == nil {
		ch.CreatedAt = parsed
	}
	return ch, true, nil
}

func (s *Store) IncrementMFAChallengeAttempts(ctx context.Context, tokenHash string, maxAttempts int) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()

	query := "SELECT attempts FROM mfa_challenges WHERE token_hash = ?"
	if s.postgres {
		query += " FOR UPDATE"
	}
	var attempts int
	err = tx.QueryRowContext(ctx, s.bind(query), tokenHash).Scan(&attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	attempts++
	if maxAttempts > 0 && attempts >= maxAttempts {
		if _, err := tx.ExecContext(ctx, s.bind("DELETE FROM mfa_challenges WHERE token_hash = ?"), tokenHash); err != nil {
			return false, err
		}
		return true, tx.Commit()
	}
	if _, err := tx.ExecContext(ctx, s.bind("UPDATE mfa_challenges SET attempts = ? WHERE token_hash = ?"), attempts, tokenHash); err != nil {
		return false, err
	}
	return false, tx.Commit()
}

func (s *Store) ConsumeMFAChallenge(ctx context.Context, tokenHash string) (domain.MFAChallenge, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.MFAChallenge{}, false, err
	}
	defer tx.Rollback()

	query := "SELECT token_hash, user_id, realm, client_ip, attempts, expires_at, created_at FROM mfa_challenges WHERE token_hash = ?"
	if s.postgres {
		query += " FOR UPDATE"
	}
	var ch domain.MFAChallenge
	var expiresRaw, createdRaw string
	err = tx.QueryRowContext(ctx, s.bind(query), tokenHash).Scan(&ch.TokenHash, &ch.UserID, &ch.Realm, &ch.ClientIP, &ch.Attempts, &expiresRaw, &createdRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.MFAChallenge{}, false, nil
	}
	if err != nil {
		return domain.MFAChallenge{}, false, err
	}
	if _, err := tx.ExecContext(ctx, s.bind("DELETE FROM mfa_challenges WHERE token_hash = ?"), tokenHash); err != nil {
		return domain.MFAChallenge{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return domain.MFAChallenge{}, false, err
	}
	if parsed, err := parseSessionTime(expiresRaw); err == nil {
		ch.ExpiresAt = parsed
	}
	if parsed, err := parseSessionTime(createdRaw); err == nil {
		ch.CreatedAt = parsed
	}
	return ch, true, nil
}

func (s *Store) DeleteUserMFAChallenges(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM mfa_challenges WHERE user_id = ?"), userID)
	return err
}

func (s *Store) PurgeExpiredMFAChallenges(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM mfa_challenges WHERE expires_at <= ?"), formatSessionTime(now))
	return err
}
