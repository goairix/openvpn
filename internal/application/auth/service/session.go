// Package service orchestrates authentication, session lifecycle, MFA, and OIDC use cases.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/goairix/openvpn/internal/application/auth/dto/response"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	sharedport "github.com/goairix/openvpn/internal/domain/shared/port"
)

const (
	// MaxSessionsPerUser caps concurrent active sessions per account across realms.
	MaxSessionsPerUser = 16
	// DefaultSessionTTL is the lifetime of an authenticated web session cookie.
	DefaultSessionTTL = 8 * time.Hour
)

// HashToken returns the hex-encoded SHA-256 digest stored instead of raw cookie tokens.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// SessionService manages authenticated web session creation, validation, rotation, and cleanup.
type SessionService struct {
	repo  authrepo.SessionRepository
	ids   sharedport.IDGenerator
	clock sharedport.Clock
}

// NewSessionService constructs a SessionService.
func NewSessionService(
	repo authrepo.SessionRepository,
	ids sharedport.IDGenerator,
	clock sharedport.Clock,
) *SessionService {
	return &SessionService{
		repo:  repo,
		ids:   ids,
		clock: clock,
	}
}

// Issue creates and persists a new session token and CSRF token for userID in realm.
func (s *SessionService) Issue(
	ctx context.Context,
	realm authmodel.SessionRealm,
	userID string,
	passwordHash string,
) (response.IssuedSession, error) {
	token, err := s.ids.NewHex(16)
	if err != nil {
		return response.IssuedSession{}, err
	}
	csrf, err := s.ids.NewHex(16)
	if err != nil {
		return response.IssuedSession{}, err
	}
	now := s.clock.Now().UTC()
	err = s.repo.Save(ctx, authmodel.SessionRecord{
		TokenHash:    HashToken(token),
		Realm:        realm,
		UserID:       userID,
		PasswordHash: passwordHash,
		CSRF:         csrf,
		ExpiresAt:    now.Add(DefaultSessionTTL),
		CreatedAt:    now,
	}, MaxSessionsPerUser)
	if err != nil {
		return response.IssuedSession{}, err
	}
	return response.IssuedSession{
		Token:     token,
		CSRF:      csrf,
		Realm:     realm,
		UserID:    userID,
		ExpiresIn: int(DefaultSessionTTL.Seconds()),
	}, nil
}

// Save persists an already-generated session token.
func (s *SessionService) Save(ctx context.Context, rawToken string, rec authmodel.SessionRecord) error {
	rec.TokenHash = HashToken(rawToken)
	return s.repo.Save(ctx, rec, MaxSessionsPerUser)
}

// Validate loads an active session for rawToken in expectedRealm, deleting expired entries lazily.
func (s *SessionService) Validate(
	ctx context.Context,
	realm authmodel.SessionRealm,
	rawToken string,
) (authmodel.SessionRecord, bool) {
	if rawToken == "" {
		return authmodel.SessionRecord{}, false
	}
	rec, found, err := s.repo.Get(ctx, HashToken(rawToken))
	if err != nil || !found {
		return authmodel.SessionRecord{}, false
	}
	if s.clock.Now().UTC().After(rec.ExpiresAt) {
		_ = s.repo.Delete(ctx, rec.TokenHash)
		return authmodel.SessionRecord{}, false
	}
	if rec.Realm != realm {
		return authmodel.SessionRecord{}, false
	}
	return rec, true
}

// Delete removes one session by raw token.
func (s *SessionService) Delete(ctx context.Context, rawToken string) error {
	if rawToken == "" {
		return nil
	}
	return s.repo.Delete(ctx, HashToken(rawToken))
}

// DeleteUserSessions revokes all active web sessions belonging to userID.
func (s *SessionService) DeleteUserSessions(ctx context.Context, userID string) error {
	if userID == "" {
		return nil
	}
	return s.repo.DeleteUserSessions(ctx, userID)
}

// RotateUserSession atomically revokes all existing sessions for userID and persists replacement.
func (s *SessionService) RotateUserSession(ctx context.Context, userID, rawToken string, rec authmodel.SessionRecord) error {
	rec.TokenHash = HashToken(rawToken)
	return s.repo.RotateUserSession(ctx, userID, rec)
}

// PurgeExpired removes expired sessions from persistence.
func (s *SessionService) PurgeExpired(ctx context.Context) error {
	return s.repo.PurgeExpired(ctx, s.clock.Now().UTC())
}
