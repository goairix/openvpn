// Package auth implements persistence repositories for web sessions, MFA records, and auth settings.
package auth

import (
	"context"
	"sync"
	"time"

	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authrepo "github.com/goairix/openvpn/internal/domain/auth/repository"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

// SessionRepository implements domain/auth/repository.SessionRepository over domain.SessionStore
// with an in-memory fallback for lightweight unit tests without a SQL session table.
type SessionRepository struct {
	store domain.SessionStore

	mu  sync.Mutex
	mem map[string]authmodel.SessionRecord
}

var _ authrepo.SessionRepository = (*SessionRepository)(nil)

// NewSessionRepository creates a SessionRepository backed by store (or in-memory map when store is nil).
func NewSessionRepository(store domain.SessionStore) *SessionRepository {
	return &SessionRepository{
		store: store,
		mem:   make(map[string]authmodel.SessionRecord),
	}
}

func (r *SessionRepository) Save(ctx context.Context, record authmodel.SessionRecord, maxPerUser int) error {
	if r.store != nil {
		return r.store.SaveSession(ctx, toDomainSession(record), maxPerUser)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := record.CreatedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	for key, existing := range r.mem {
		if now.After(existing.ExpiresAt) {
			delete(r.mem, key)
		}
	}
	if maxPerUser > 0 {
		var oldestKey string
		var oldestExpiry time.Time
		count := 0
		for key, existing := range r.mem {
			if existing.UserID != record.UserID {
				continue
			}
			count++
			if oldestKey == "" || existing.ExpiresAt.Before(oldestExpiry) {
				oldestKey, oldestExpiry = key, existing.ExpiresAt
			}
		}
		if count >= maxPerUser && oldestKey != "" {
			delete(r.mem, oldestKey)
		}
	}
	r.mem[record.TokenHash] = record
	return nil
}

func (r *SessionRepository) Get(ctx context.Context, tokenHash string) (authmodel.SessionRecord, bool, error) {
	if r.store != nil {
		rec, found, err := r.store.GetSession(ctx, tokenHash)
		if err != nil || !found {
			return authmodel.SessionRecord{}, found, err
		}
		return fromDomainSession(rec), true, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.mem[tokenHash]
	return rec, ok, nil
}

func (r *SessionRepository) Delete(ctx context.Context, tokenHash string) error {
	if r.store != nil {
		return r.store.DeleteSession(ctx, tokenHash)
	}
	r.mu.Lock()
	delete(r.mem, tokenHash)
	r.mu.Unlock()
	return nil
}

func (r *SessionRepository) DeleteUserSessions(ctx context.Context, userID string) error {
	if r.store != nil {
		return r.store.DeleteUserSessions(ctx, userID)
	}
	r.mu.Lock()
	for key, existing := range r.mem {
		if existing.UserID == userID {
			delete(r.mem, key)
		}
	}
	r.mu.Unlock()
	return nil
}

func (r *SessionRepository) RotateUserSession(ctx context.Context, userID string, replacement authmodel.SessionRecord) error {
	if r.store != nil {
		return r.store.RotateUserSession(ctx, userID, toDomainSession(replacement))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, existing := range r.mem {
		if existing.UserID == userID {
			delete(r.mem, key)
		}
	}
	r.mem[replacement.TokenHash] = replacement
	return nil
}

func (r *SessionRepository) PurgeExpired(ctx context.Context, now time.Time) error {
	if r.store != nil {
		return r.store.PurgeExpiredSessions(ctx, now)
	}
	r.mu.Lock()
	for key, existing := range r.mem {
		if now.After(existing.ExpiresAt) {
			delete(r.mem, key)
		}
	}
	r.mu.Unlock()
	return nil
}

func toDomainSession(rec authmodel.SessionRecord) domain.SessionRecord {
	return domain.SessionRecord{
		TokenHash:    rec.TokenHash,
		Realm:        string(rec.Realm),
		UserID:       rec.UserID,
		PasswordHash: rec.PasswordHash,
		CSRF:         rec.CSRF,
		ExpiresAt:    rec.ExpiresAt.UTC(),
		CreatedAt:    rec.CreatedAt.UTC(),
	}
}

func fromDomainSession(rec domain.SessionRecord) authmodel.SessionRecord {
	return authmodel.SessionRecord{
		TokenHash:    rec.TokenHash,
		Realm:        authmodel.SessionRealm(rec.Realm),
		UserID:       rec.UserID,
		PasswordHash: rec.PasswordHash,
		CSRF:         rec.CSRF,
		ExpiresAt:    rec.ExpiresAt,
		CreatedAt:    rec.CreatedAt,
	}
}
