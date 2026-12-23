package admin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/domain"
)

// maxSessionsPerUser caps concurrent active sessions per account across realms,
// evicting the oldest sessions rather than blocking new logins globally.
const maxSessionsPerUser = 16

func sessionTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func resolveSessionStore(options Options) domain.SessionStore {
	if options.SessionStore != nil {
		return options.SessionStore
	}
	if provider, ok := options.DB.(interface{ SessionStore() domain.SessionStore }); ok {
		return provider.SessionStore()
	}
	if direct, ok := options.DB.(domain.SessionStore); ok {
		return direct
	}
	return nil
}

func (a *app) saveSession(ctx context.Context, token string, value session, now time.Time) error {
	if a.sessionStore != nil {
		return a.sessionStore.SaveSession(ctx, domain.SessionRecord{
			TokenHash:    sessionTokenHash(token),
			Realm:        string(value.realm),
			UserID:       value.userID,
			PasswordHash: value.passwordHash,
			CSRF:         value.csrf,
			ExpiresAt:    value.expires.UTC(),
			CreatedAt:    now.UTC(),
		}, maxSessionsPerUser)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, existing := range a.sessions {
		if now.After(existing.expires) {
			delete(a.sessions, key)
		}
	}
	var oldestKey string
	var oldestExpiry time.Time
	count := 0
	for key, existing := range a.sessions {
		if existing.userID != value.userID {
			continue
		}
		count++
		if oldestKey == "" || existing.expires.Before(oldestExpiry) {
			oldestKey, oldestExpiry = key, existing.expires
		}
	}
	if count >= maxSessionsPerUser && oldestKey != "" {
		delete(a.sessions, oldestKey)
	}
	a.sessions[token] = value
	return nil
}

func (a *app) deleteSession(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	if a.sessionStore != nil {
		return a.sessionStore.DeleteSession(ctx, sessionTokenHash(token))
	}
	a.mu.Lock()
	delete(a.sessions, token)
	a.mu.Unlock()
	return nil
}

func (a *app) deleteUserSessions(ctx context.Context, userID string) {
	if userID == "" {
		return
	}
	if a.sessionStore != nil {
		_ = a.sessionStore.DeleteUserSessions(ctx, userID)
		return
	}
	a.mu.Lock()
	for key, value := range a.sessions {
		if value.userID == userID {
			delete(a.sessions, key)
		}
	}
	a.mu.Unlock()
}

func (a *app) rotateUserSession(ctx context.Context, userID, token string, value session, now time.Time) error {
	if a.sessionStore != nil {
		return a.sessionStore.RotateUserSession(ctx, userID, domain.SessionRecord{
			TokenHash:    sessionTokenHash(token),
			Realm:        string(value.realm),
			UserID:       value.userID,
			PasswordHash: value.passwordHash,
			CSRF:         value.csrf,
			ExpiresAt:    value.expires.UTC(),
			CreatedAt:    now.UTC(),
		})
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for key, existing := range a.sessions {
		if existing.userID == userID {
			delete(a.sessions, key)
		}
	}
	a.sessions[token] = value
	return nil
}

func (a *app) purgeExpiredSessions(ctx context.Context) {
	now := time.Now().UTC()
	if a.sessionStore != nil {
		_ = a.sessionStore.PurgeExpiredSessions(ctx, now)
		return
	}
	a.mu.Lock()
	for key, value := range a.sessions {
		if now.After(value.expires) {
			delete(a.sessions, key)
		}
	}
	a.mu.Unlock()
}

func (a *app) session(r *http.Request) (string, session) {
	realm := requestRealm(r)
	cookie, err := r.Cookie(realm.cookieName())
	if err != nil || cookie.Value == "" {
		return "", session{}
	}
	now := time.Now()
	if a.sessionStore != nil {
		record, found, err := a.sessionStore.GetSession(r.Context(), sessionTokenHash(cookie.Value))
		if err != nil || !found {
			return "", session{}
		}
		if now.After(record.ExpiresAt) {
			_ = a.sessionStore.DeleteSession(r.Context(), record.TokenHash)
			return "", session{}
		}
		if sessionRealm(record.Realm) != realm {
			return "", session{}
		}
		return cookie.Value, session{
			realm:        sessionRealm(record.Realm),
			userID:       record.UserID,
			passwordHash: record.PasswordHash,
			csrf:         record.CSRF,
			expires:      record.ExpiresAt,
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	value := a.sessions[cookie.Value]
	if time.Now().After(value.expires) {
		delete(a.sessions, cookie.Value)
		return "", session{}
	}
	if value.realm != realm {
		return "", session{}
	}
	return cookie.Value, value
}
