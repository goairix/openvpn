package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// Fixed-width UTC layout guarantees identical lexicographical ordering in SQLite and PostgreSQL.
const sessionTimeLayout = "2006-01-02T15:04:05.000000000Z"

var _ domain.SessionStore = (*Store)(nil)

func formatSessionTime(t time.Time) string {
	return t.UTC().Format(sessionTimeLayout)
}

func parseSessionTime(raw string) (time.Time, error) {
	if parsed, err := time.Parse(sessionTimeLayout, raw); err == nil {
		return parsed, nil
	}
	return time.Parse(time.RFC3339Nano, raw)
}

// SaveSession persists a hashed session and evicts oldest sessions for the user beyond maxPerUser.
func (s *Store) SaveSession(ctx context.Context, record domain.SessionRecord, maxPerUser int) error {
	if record.CreatedAt.IsZero() {
		record.CreatedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	nowText := formatSessionTime(record.CreatedAt)
	if _, err := tx.ExecContext(ctx, s.bind("DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?"), record.UserID, nowText); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind(`
		INSERT INTO sessions (token_hash, realm, user_id, password_hash, csrf, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(token_hash) DO UPDATE SET
			realm = excluded.realm,
			user_id = excluded.user_id,
			password_hash = excluded.password_hash,
			csrf = excluded.csrf,
			expires_at = excluded.expires_at,
			created_at = excluded.created_at
	`), record.TokenHash, record.Realm, record.UserID, record.PasswordHash, record.CSRF, formatSessionTime(record.ExpiresAt), nowText); err != nil {
		return err
	}

	if maxPerUser > 0 {
		rows, err := tx.QueryContext(ctx, s.bind("SELECT token_hash FROM sessions WHERE user_id = ? ORDER BY created_at DESC, token_hash DESC"), record.UserID)
		if err != nil {
			return err
		}
		var hashes []string
		for rows.Next() {
			var hash string
			if err := rows.Scan(&hash); err != nil {
				rows.Close()
				return err
			}
			hashes = append(hashes, hash)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, stale := range hashes[min(len(hashes), maxPerUser):] {
			if _, err := tx.ExecContext(ctx, s.bind("DELETE FROM sessions WHERE token_hash = ?"), stale); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// GetSession reads a single session record by its SHA-256 token hash.
func (s *Store) GetSession(ctx context.Context, tokenHash string) (domain.SessionRecord, bool, error) {
	var record domain.SessionRecord
	var expiresRaw, createdRaw string
	err := s.db.QueryRowContext(ctx, s.bind(`
		SELECT token_hash, realm, user_id, password_hash, csrf, expires_at, created_at
		FROM sessions WHERE token_hash = ?
	`), tokenHash).Scan(&record.TokenHash, &record.Realm, &record.UserID, &record.PasswordHash, &record.CSRF, &expiresRaw, &createdRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.SessionRecord{}, false, nil
	}
	if err != nil {
		return domain.SessionRecord{}, false, err
	}
	expiresAt, err := parseSessionTime(expiresRaw)
	if err != nil {
		return domain.SessionRecord{}, false, err
	}
	createdAt, err := parseSessionTime(createdRaw)
	if err != nil {
		return domain.SessionRecord{}, false, err
	}
	record.ExpiresAt = expiresAt
	record.CreatedAt = createdAt
	return record, true, nil
}

// DeleteSession removes one persisted session by token hash.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM sessions WHERE token_hash = ?"), tokenHash)
	return err
}

// DeleteUserSessions removes all persisted sessions belonging to a user.
func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM sessions WHERE user_id = ?"), userID)
	return err
}

// RotateUserSession atomically deletes all sessions for userID and stores replacement.
func (s *Store) RotateUserSession(ctx context.Context, userID string, replacement domain.SessionRecord) error {
	if replacement.CreatedAt.IsZero() {
		replacement.CreatedAt = time.Now().UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, s.bind("DELETE FROM sessions WHERE user_id = ?"), userID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.bind(`
		INSERT INTO sessions (token_hash, realm, user_id, password_hash, csrf, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`), replacement.TokenHash, replacement.Realm, replacement.UserID, replacement.PasswordHash, replacement.CSRF, formatSessionTime(replacement.ExpiresAt), formatSessionTime(replacement.CreatedAt)); err != nil {
		return err
	}
	return tx.Commit()
}

// PurgeExpiredSessions removes all sessions whose expiry timestamp has passed.
func (s *Store) PurgeExpiredSessions(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind("DELETE FROM sessions WHERE expires_at <= ?"), formatSessionTime(now))
	return err
}
