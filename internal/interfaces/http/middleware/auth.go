package middleware

import (
	"context"
	"net/http"
	"sync"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

type sessionContextKey struct{}

// SessionAuthenticator separates lightweight session lookup (pre-CSRF/pre-lock) from live principal
// resolution (post-CSRF/under mutation lock), avoiding premature state reads or side effects.
type SessionAuthenticator interface {
	LookupSession(ctx context.Context, realm authmodel.SessionRealm, token string) (authmodel.SessionRecord, bool)
	ResolvePrincipal(ctx context.Context, rec authmodel.SessionRecord, token string) (authapp.AuthenticatedSession, bool, error)
}

// SessionContext retrieves the authenticated session attached by Guard.
func SessionContext(r *http.Request) authapp.AuthenticatedSession {
	sess, _ := r.Context().Value(sessionContextKey{}).(authapp.AuthenticatedSession)
	return sess
}

// Principal retrieves the authenticated user attached by Guard.
func Principal(r *http.Request) idmodel.User {
	return SessionContext(r).User
}

// RealmGuard rejects /api/* requests bearing an unknown X-Session-Realm header.
func RealmGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
			if realm := RequestRealm(r); !realm.Valid() {
				api.WriteError(w, sharederr.ErrValidation.WithMessage("未知的登录端"))
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// Guard wraps an authenticated route pattern with session lookup, CSRF, realm isolation,
// mutation-lock serialization, live principal/password-hash verification, password-change and
// MFA-enrollment gates, and default-deny module RBAC.
func Guard(
	authenticator SessionAuthenticator,
	mutationMu *sync.Mutex,
	pattern string,
	next http.HandlerFunc,
) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		realm := RequestRealm(r)
		cookie, err := r.Cookie(realm.CookieName())
		if err != nil || cookie.Value == "" {
			api.WriteError(w, sharederr.ErrUnauthorized.WithMessage("需要登录"))
			return
		}
		rec, ok := authenticator.LookupSession(r.Context(), realm, cookie.Value)
		if !ok || rec.CSRF == "" {
			api.WriteError(w, sharederr.ErrUnauthorized.WithMessage("需要登录"))
			return
		}
		if r.Method != http.MethodGet && !ValidateCSRF(rec.CSRF, r.Header.Get("X-CSRF-Token")) {
			api.WriteError(w, sharederr.ErrForbidden.WithMessage("请求校验失败"))
			return
		}
		if rec.Realm == authmodel.RealmPersonal && !PersonalRoute(pattern) {
			api.WriteError(w, sharederr.ErrForbidden)
			return
		}
		if mutationMu != nil && r.Method != http.MethodGet && r.URL.Path != "/api/session" && !MutationLockExempt(pattern) {
			mutationMu.Lock()
			defer mutationMu.Unlock()
		}
		sess, valid, authErr := authenticator.ResolvePrincipal(r.Context(), rec, cookie.Value)
		if authErr != nil {
			api.WriteError(w, authErr)
			return
		}
		if !valid {
			api.WriteError(w, sharederr.ErrUnauthorized.WithMessage("会话已失效"))
			return
		}
		if sess.MustChangePassword && !PasswordChangeExempt(pattern) {
			api.WriteJSON(w, http.StatusForbidden, map[string]string{
				"Error": "请先修改初始密码",
				"Code":  "PASSWORD_CHANGE_REQUIRED",
			})
			return
		}
		if sess.MFASetupRequired && !MFASetupExempt(pattern) {
			api.WriteJSON(w, http.StatusForbidden, map[string]string{
				"Error": "管理员必须先完成 2FA 绑定",
				"Code":  "MFA_SETUP_REQUIRED",
			})
			return
		}
		if !Permitted(sess.User, pattern) {
			api.WriteError(w, sharederr.ErrForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), sessionContextKey{}, sess)
		next(w, r.WithContext(ctx))
	}
}
