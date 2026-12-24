package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// CreateWebAuthnCredential inserts one registered Passkey / FIDO2 credential.
func (s *Store) CreateWebAuthnCredential(ctx context.Context, cred authmodel.WebAuthnCredential) error {
	trJSON, err := json.Marshal(cred.Transports)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.bind(`
		INSERT INTO webauthn_credentials (
			id, user_id, name, credential_id, public_key_cose,
			algorithm, sign_count, transports_json, created_at, last_used_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '')
	`),
		cred.ID,
		cred.UserID,
		cred.Name,
		cred.CredentialID,
		cred.PublicKeyCOSE,
		cred.Algorithm,
		cred.SignCount,
		string(trJSON),
		cred.CreatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func scanWebAuthnCredential(scanner interface{ Scan(dest ...any) error }) (authmodel.WebAuthnCredential, error) {
	var (
		cred      authmodel.WebAuthnCredential
		trJSON    string
		createdAt string
		lastUsed  string
	)
	if err := scanner.Scan(
		&cred.ID,
		&cred.UserID,
		&cred.Name,
		&cred.CredentialID,
		&cred.PublicKeyCOSE,
		&cred.Algorithm,
		&cred.SignCount,
		&trJSON,
		&createdAt,
		&lastUsed,
	); err != nil {
		return authmodel.WebAuthnCredential{}, err
	}
	if trJSON != "" {
		_ = json.Unmarshal([]byte(trJSON), &cred.Transports)
	}
	if ts, err := time.Parse(time.RFC3339Nano, createdAt); err == nil {
		cred.CreatedAt = ts
	}
	if lastUsed != "" {
		if ts, err := time.Parse(time.RFC3339Nano, lastUsed); err == nil {
			cred.LastUsedAt = &ts
		}
	}
	return cred, nil
}

// ListUserWebAuthnCredentials lists all Passkeys belonging to userID, newest first.
func (s *Store) ListUserWebAuthnCredentials(ctx context.Context, userID string) ([]authmodel.WebAuthnCredential, error) {
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT id, user_id, name, credential_id, public_key_cose,
		       algorithm, sign_count, transports_json, created_at, last_used_at
		FROM webauthn_credentials
		WHERE user_id = ?
		ORDER BY created_at DESC
	`), userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]authmodel.WebAuthnCredential, 0)
	for rows.Next() {
		c, err := scanWebAuthnCredential(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetWebAuthnCredentialByID loads one Passkey by internal ID.
func (s *Store) GetWebAuthnCredentialByID(ctx context.Context, id string) (authmodel.WebAuthnCredential, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, user_id, name, credential_id, public_key_cose,
		       algorithm, sign_count, transports_json, created_at, last_used_at
		FROM webauthn_credentials
		WHERE id = ?
	`), id)
	c, err := scanWebAuthnCredential(row)
	if errors.Is(err, sql.ErrNoRows) {
		return authmodel.WebAuthnCredential{}, false, nil
	}
	if err != nil {
		return authmodel.WebAuthnCredential{}, false, err
	}
	return c, true, nil
}

// GetWebAuthnCredentialByCredID loads one Passkey by its base64url CredentialID.
func (s *Store) GetWebAuthnCredentialByCredID(ctx context.Context, credID string) (authmodel.WebAuthnCredential, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, user_id, name, credential_id, public_key_cose,
		       algorithm, sign_count, transports_json, created_at, last_used_at
		FROM webauthn_credentials
		WHERE credential_id = ?
	`), credID)
	c, err := scanWebAuthnCredential(row)
	if errors.Is(err, sql.ErrNoRows) {
		return authmodel.WebAuthnCredential{}, false, nil
	}
	if err != nil {
		return authmodel.WebAuthnCredential{}, false, err
	}
	return c, true, nil
}

// UpdateWebAuthnSignCount updates the authenticator sign counter and last_used_at timestamp.
func (s *Store) UpdateWebAuthnSignCount(ctx context.Context, id string, signCount uint32, lastUsedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE webauthn_credentials
		SET sign_count = ?, last_used_at = ?
		WHERE id = ?
	`), signCount, lastUsedAt.UTC().Format(time.RFC3339Nano), id)
	return err
}

// DeleteWebAuthnCredential deletes one Passkey by internal ID.
func (s *Store) DeleteWebAuthnCredential(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, s.bind(`DELETE FROM webauthn_credentials WHERE id = ?`), id)
	return err
}

// CountAllWebAuthnCredentials returns the total number of registered Passkeys across all users.
func (s *Store) CountAllWebAuthnCredentials(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM webauthn_credentials`).Scan(&n)
	return n, err
}
