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

// SessionAuthenticator validates an opaque session token for a given portal realm.
type SessionAuthenticator interface {
	AuthenticateSession(ctx context.Context, realm authmodel.SessionRealm, token string) (authapp.AuthenticatedSession, bool, error)
}

// SessionContext retrieves the authenticated session attached by SessionGuard.
func SessionContext(r *http.Request) authapp.AuthenticatedSession {
	sess, _ := r.Context().Value(sessionContextKey{}).(authapp.AuthenticatedSession)
	return sess
}

// Principal retrieves the authenticated user attached by SessionGuard.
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

// Guard wraps an authenticated route pattern with session, CSRF, realm, mutation-lock,
// password-change, MFA-enrollment, and default-deny RBAC checks.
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
		// Validate session before taking mutation lock so unauthenticated/CSRF-invalid calls fail fast.
		// We re-verify live user status under the mutation lock when mutating.
		sess, ok, authErr := authenticator.AuthenticateSession(r.Context(), realm, cookie.Value)
		if authErr != nil {
			api.WriteError(w, authErr)
			return
		}
		if !ok || sess.CSRF == "" {
			api.WriteError(w, sharederr.ErrUnauthorized.WithMessage("需要登录"))
			return
		}
		if r.Method != http.MethodGet && !ValidateCSRF(sess.CSRF, r.Header.Get("X-CSRF-Token")) {
			api.WriteError(w, sharederr.ErrForbidden.WithMessage("请求校验失败"))
			return
		}
		if sess.Realm == authmodel.RealmPersonal && !PersonalRoute(pattern) {
			api.WriteError(w, sharederr.ErrForbidden)
			return
		}
		locked := false
		if mutationMu != nil && r.Method != http.MethodGet && r.URL.Path != "/api/session" && !MutationLockExempt(pattern) {
			mutationMu.Lock()
			locked = true
			defer mutationMu.Unlock()
			// Re-check live principal after acquiring the mutation lock.
			sess, ok, authErr = authenticator.AuthenticateSession(r.Context(), realm, cookie.Value)
			if authErr != nil {
				api.WriteError(w, authErr)
				return
			}
			if !ok {
				api.WriteError(w, sharederr.ErrUnauthorized.WithMessage("会话已失效"))
				return
			}
		}
		_ = locked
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
