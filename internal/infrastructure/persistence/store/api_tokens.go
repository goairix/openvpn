package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

// ensureSQLiteColumn idempotently adds a column to a SQLite table using PRAGMA table_info.
func ensureSQLiteColumn(ctx context.Context, db *sql.DB, table, column, colDef string) error {
	rows, err := db.QueryContext(ctx, fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			dfltValue  sql.NullString
			primaryKey int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltValue, &primaryKey); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = db.ExecContext(ctx, fmt.Sprintf("ALTER TABLE %s ADD COLUMN %s %s", table, column, colDef))
	return err
}

// CreateAPIToken inserts one hashed API token record.
func (s *Store) CreateAPIToken(ctx context.Context, tok authmodel.APIToken) error {
	mods, err := json.Marshal(tok.Modules)
	if err != nil {
		return err
	}
	expiresAt := ""
	if tok.ExpiresAt != nil && !tok.ExpiresAt.IsZero() {
		expiresAt = tok.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	readOnly := 0
	if tok.ReadOnly {
		readOnly = 1
	}
	_, err = s.db.ExecContext(ctx, s.bind(`
		INSERT INTO api_tokens (
			id, kind, name, owner_user_id, token_prefix, token_hash,
			modules_json, read_only, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', '', '')
	`),
		tok.ID,
		string(tok.Kind),
		tok.Name,
		tok.OwnerUserID,
		tok.TokenPrefix,
		tok.TokenHash,
		string(mods),
		readOnly,
		tok.CreatedBy,
		tok.CreatedAt.UTC().Format(time.RFC3339Nano),
		expiresAt,
	)
	return err
}

func scanAPIToken(scanner interface{ Scan(dest ...any) error }) (authmodel.APIToken, error) {
	var (
		tok       authmodel.APIToken
		kind      string
		modsJSON  string
		readOnly  int
		createdAt string
		expiresAt string
		lastUsed  string
		revokedAt string
	)
	if err := scanner.Scan(
		&tok.ID,
		&kind,
		&tok.Name,
		&tok.OwnerUserID,
		&tok.TokenPrefix,
		&tok.TokenHash,
		&modsJSON,
		&readOnly,
		&tok.CreatedBy,
		&createdAt,
		&expiresAt,
		&lastUsed,
		&tok.LastUsedIP,
		&revokedAt,
	); err != nil {
		return authmodel.APIToken{}, err
	}
	tok.Kind = authmodel.APITokenKind(kind)
	tok.ReadOnly = readOnly != 0
	if modsJSON != "" {
		var mods []idmodel.Module
		if err := json.Unmarshal([]byte(modsJSON), &mods); err == nil {
			tok.Modules = mods
		}
	}
	if ts, err := time.Parse(time.RFC3339Nano, createdAt); err == nil {
		tok.CreatedAt = ts
	}
	if expiresAt != "" {
		if ts, err := time.Parse(time.RFC3339Nano, expiresAt); err == nil {
			tok.ExpiresAt = &ts
		}
	}
	if lastUsed != "" {
		if ts, err := time.Parse(time.RFC3339Nano, lastUsed); err == nil {
			tok.LastUsedAt = &ts
		}
	}
	if revokedAt != "" {
		if ts, err := time.Parse(time.RFC3339Nano, revokedAt); err == nil {
			tok.RevokedAt = &ts
		}
	}
	return tok, nil
}

// ListAPITokensByKind returns tokens of kind (filtered by ownerUserID when non-empty), newest first.
func (s *Store) ListAPITokensByKind(ctx context.Context, kind authmodel.APITokenKind, ownerUserID string) ([]authmodel.APIToken, error) {
	var (
		rows *sql.Rows
		err  error
	)
	if ownerUserID != "" {
		rows, err = s.db.QueryContext(ctx, s.bind(`
			SELECT id, kind, name, owner_user_id, token_prefix, token_hash,
			       modules_json, read_only, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at
			FROM api_tokens
			WHERE kind = ? AND owner_user_id = ?
			ORDER BY created_at DESC
		`), string(kind), ownerUserID)
	} else {
		rows, err = s.db.QueryContext(ctx, s.bind(`
			SELECT id, kind, name, owner_user_id, token_prefix, token_hash,
			       modules_json, read_only, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at
			FROM api_tokens
			WHERE kind = ?
			ORDER BY created_at DESC
		`), string(kind))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]authmodel.APIToken, 0)
	for rows.Next() {
		tok, err := scanAPIToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

// GetAPITokenByID loads one token by ID.
func (s *Store) GetAPITokenByID(ctx context.Context, id string) (authmodel.APIToken, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, kind, name, owner_user_id, token_prefix, token_hash,
		       modules_json, read_only, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at
		FROM api_tokens
		WHERE id = ?
	`), id)
	tok, err := scanAPIToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return authmodel.APIToken{}, false, nil
	}
	if err != nil {
		return authmodel.APIToken{}, false, err
	}
	return tok, true, nil
}

// LookupAPITokenByHash loads one token by its SHA-256 hex digest.
func (s *Store) LookupAPITokenByHash(ctx context.Context, tokenHash string) (authmodel.APIToken, bool, error) {
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, kind, name, owner_user_id, token_prefix, token_hash,
		       modules_json, read_only, created_by, created_at, expires_at, last_used_at, last_used_ip, revoked_at
		FROM api_tokens
		WHERE token_hash = ?
	`), tokenHash)
	tok, err := scanAPIToken(row)
	if errors.Is(err, sql.ErrNoRows) {
		return authmodel.APIToken{}, false, nil
	}
	if err != nil {
		return authmodel.APIToken{}, false, err
	}
	return tok, true, nil
}

// RotateAPITokenHash replaces the prefix and SHA-256 hash of an active (unrevoked) token.
func (s *Store) RotateAPITokenHash(ctx context.Context, id, newPrefix, newHash string) error {
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE api_tokens
		SET token_prefix = ?, token_hash = ?
		WHERE id = ? AND revoked_at = ''
	`), newPrefix, newHash, id)
	return err
}

// RevokeAPIToken marks an API token revoked permanently.
func (s *Store) RevokeAPIToken(ctx context.Context, id string, revokedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE api_tokens
		SET revoked_at = ?
		WHERE id = ? AND revoked_at = ''
	`), revokedAt.UTC().Format(time.RFC3339Nano), id)
	return err
}

// TouchAPITokenUsage updates last_used_at and last_used_ip for an API token.
func (s *Store) TouchAPITokenUsage(ctx context.Context, id string, usedAt time.Time, ip string) error {
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE api_tokens
		SET last_used_at = ?, last_used_ip = ?
		WHERE id = ?
	`), usedAt.UTC().Format(time.RFC3339Nano), ip, id)
	return err
}

// CountActivePersonalAPITokens counts non-revoked, non-expired personal_sync tokens owned by ownerUserID.
func (s *Store) CountActivePersonalAPITokens(ctx context.Context, ownerUserID string, now time.Time) (int, error) {
	nowStr := now.UTC().Format(time.RFC3339Nano)
	var count int
	err := s.db.QueryRowContext(ctx, s.bind(`
		SELECT COUNT(*)
		FROM api_tokens
		WHERE kind = ? AND owner_user_id = ? AND revoked_at = '' AND (expires_at = '' OR expires_at > ?)
	`), string(authmodel.TokenKindPersonalSync), ownerUserID, nowStr).Scan(&count)
	return count, err
}
