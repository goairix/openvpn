package admin

import (
	"context"
	"net/http"
	"time"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	"github.com/goairix/openvpn/internal/domain"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
)

func sessionTokenHash(token string) string {
	return authapp.HashToken(token)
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
	return a.sessionService.Save(ctx, token, authmodel.SessionRecord{
		Realm:        authmodel.SessionRealm(value.realm),
		UserID:       value.userID,
		PasswordHash: value.passwordHash,
		CSRF:         value.csrf,
		ExpiresAt:    value.expires.UTC(),
		CreatedAt:    now.UTC(),
	})
}

func (a *app) deleteSession(ctx context.Context, token string) error {
	return a.sessionService.Delete(ctx, token)
}

func (a *app) deleteUserSessions(ctx context.Context, userID string) {
	_ = a.sessionService.DeleteUserSessions(ctx, userID)
}

func (a *app) rotateUserSession(ctx context.Context, userID, token string, value session, now time.Time) error {
	return a.sessionService.RotateUserSession(ctx, userID, token, authmodel.SessionRecord{
		Realm:        authmodel.SessionRealm(value.realm),
		UserID:       value.userID,
		PasswordHash: value.passwordHash,
		CSRF:         value.csrf,
		ExpiresAt:    value.expires.UTC(),
		CreatedAt:    now.UTC(),
	})
}

func (a *app) purgeExpiredSessions(ctx context.Context) {
	_ = a.sessionService.PurgeExpired(ctx)
}

func (a *app) session(r *http.Request) (string, session) {
	realm := requestRealm(r)
	cookie, err := r.Cookie(realm.cookieName())
	if err != nil || cookie.Value == "" {
		return "", session{}
	}
	rec, ok := a.sessionService.Validate(r.Context(), authmodel.SessionRealm(realm), cookie.Value)
	if !ok {
		return "", session{}
	}
	return cookie.Value, session{
		realm:        sessionRealm(rec.Realm),
		userID:       rec.UserID,
		passwordHash: rec.PasswordHash,
		csrf:         rec.CSRF,
		expires:      rec.ExpiresAt,
	}
}
