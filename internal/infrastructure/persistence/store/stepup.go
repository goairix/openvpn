package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

// CreateStepUpGrant inserts a newly verified Step-Up data-plane pass.
func (s *Store) CreateStepUpGrant(ctx context.Context, g authmodel.StepUpGrant) error {
	gw := g.GatewayID
	if gw == "" {
		gw = "default"
	}
	_, err := s.db.ExecContext(ctx, s.bind(`
		INSERT INTO stepup_grants (
			id, user_id, gateway_id, verified_method, client_ip, verified_at, expires_at, revoked_at, revoked_by
		) VALUES (?, ?, ?, ?, ?, ?, ?, '', '')
	`),
		g.ID, g.UserID, gw, g.VerifiedMethod, g.ClientIP,
		formatSessionTime(g.VerifiedAt.UTC()), formatSessionTime(g.ExpiresAt.UTC()),
	)
	return err
}

// ActiveStepUpByUser returns the latest active (unrevoked, unexpired) Step-Up pass for userID.
func (s *Store) ActiveStepUpByUser(ctx context.Context, userID string, now time.Time) (authmodel.StepUpGrant, bool, error) {
	nowStr := formatSessionTime(now.UTC())
	row := s.db.QueryRowContext(ctx, s.bind(`
		SELECT id, user_id, gateway_id, verified_method, client_ip, verified_at, expires_at
		FROM stepup_grants
		WHERE user_id = ? AND revoked_at = '' AND expires_at > ?
		ORDER BY expires_at DESC LIMIT 1
	`), userID, nowStr)
	var g authmodel.StepUpGrant
	var verStr, expStr string
	err := row.Scan(&g.ID, &g.UserID, &g.GatewayID, &g.VerifiedMethod, &g.ClientIP, &verStr, &expStr)
	if errors.Is(err, sql.ErrNoRows) {
		return authmodel.StepUpGrant{}, false, nil
	}
	if err != nil {
		return authmodel.StepUpGrant{}, false, err
	}
	g.VerifiedAt, _ = time.Parse(time.RFC3339Nano, verStr)
	g.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	return g, true, nil
}

// ActiveStepUpMap returns userID -> max(expires_at) for all currently active Step-Up passes.
func (s *Store) ActiveStepUpMap(ctx context.Context, now time.Time) (map[string]time.Time, error) {
	nowStr := formatSessionTime(now.UTC())
	rows, err := s.db.QueryContext(ctx, s.bind(`
		SELECT user_id, MAX(expires_at)
		FROM stepup_grants
		WHERE revoked_at = '' AND expires_at > ?
		GROUP BY user_id
	`), nowStr)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[string]time.Time)
	for rows.Next() {
		var userID, expStr string
		if err := rows.Scan(&userID, &expStr); err != nil {
			return nil, err
		}
		if t, err := time.Parse(time.RFC3339Nano, expStr); err == nil {
			out[userID] = t.UTC()
		}
	}
	return out, rows.Err()
}

// RevokeStepUpByUser marks all active Step-Up passes for userID as revoked immediately.
func (s *Store) RevokeStepUpByUser(ctx context.Context, userID, revokedBy string, now time.Time) error {
	nowStr := formatSessionTime(now.UTC())
	_, err := s.db.ExecContext(ctx, s.bind(`
		UPDATE stepup_grants SET revoked_at = ?, revoked_by = ?
		WHERE user_id = ? AND revoked_at = ''
	`), nowStr, revokedBy, userID)
	return err
}

// PurgeExpiredStepUpBefore deletes old expired/revoked Step-Up history records before cutoff.
func (s *Store) PurgeExpiredStepUpBefore(ctx context.Context, before time.Time) error {
	cutoff := formatSessionTime(before.UTC())
	_, err := s.db.ExecContext(ctx, s.bind(`
		DELETE FROM stepup_grants WHERE expires_at < ? OR (revoked_at != '' AND revoked_at < ?)
	`), cutoff, cutoff)
	return err
}
