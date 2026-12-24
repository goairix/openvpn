package admin

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/goairix/openvpn/internal/domain"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	authhandler "github.com/goairix/openvpn/internal/interfaces/http/handler/auth"
)

const mfaChallengeCookie = authhandler.MFAChallengeCookieName

func resolveMFAStore(options Options) domain.MFAStore {
	if options.MFAStore != nil {
		return options.MFAStore
	}
	if provider, ok := options.DB.(interface{ MFAStore() domain.MFAStore }); ok {
		return provider.MFAStore()
	}
	if direct, ok := options.DB.(domain.MFAStore); ok {
		return direct
	}
	return nil
}

func (a *app) isMFAEnabled(ctx context.Context, userID string) (bool, error) {
	return a.mfaService.IsEnabled(ctx, userID)
}

func (a *app) mfaSetupRequired(ctx context.Context, state domain.State, user domain.User) (bool, error) {
	if !user.Admin || !state.SecurityPolicy.RequireAdminMFA {
		return false, nil
	}
	enabled, err := a.isMFAEnabled(ctx, user.ID)
	if err != nil {
		return false, err
	}
	return !enabled, nil
}

func (a *app) deleteUserMFA(ctx context.Context, userID string) error {
	return a.mfaService.DeleteUserMFA(ctx, userID)
}

func (a *app) deleteUserMFAChallenges(ctx context.Context, userID string) {
	a.mfaService.DeleteUserChallenges(ctx, userID)
}

func (a *app) purgeExpiredMFAChallenges(ctx context.Context) {
	a.mfaService.PurgeExpiredChallenges(ctx)
}

func mfaSetupExempt(pattern string) bool {
	switch pattern {
	case "GET /api/session", "DELETE /api/session", "PUT /api/me/password",
		"GET /api/me/mfa", "POST /api/me/mfa/setup", "POST /api/me/mfa/confirm":
		return true
	default:
		return false
	}
}

func (a *app) issueMFAChallenge(ctx context.Context, w http.ResponseWriter, r *http.Request, realm sessionRealm, userID string) error {
	token, err := a.mfaService.IssueChallenge(ctx, authmodel.SessionRealm(realm), userID, clientIP(r, a.options.TrustedProxies))
	if err != nil {
		return err
	}
	a.mfaHandler.SetChallengeCookie(w, token)
	return nil
}

func (a *app) verifyTOTP(w http.ResponseWriter, r *http.Request) {
	realm := requestRealm(r)
	userID, ok := a.mfaHandler.VerifyChallenge(w, r, authmodel.SessionRealm(realm), clientIP(r, a.options.TrustedProxies))
	if !ok {
		return
	}
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	idx := slices.IndexFunc(state.Users, func(u domain.User) bool { return u.ID == userID })
	if idx < 0 {
		fail(w, 401, domain.ErrForbidden)
		return
	}
	a.issueSessionResponse(w, r, realm, state, state.Users[idx], true)
}

func (a *app) issueSessionResponse(w http.ResponseWriter, r *http.Request, realm sessionRealm, state domain.State, user domain.User, mfaEnabled bool) {
	token, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	csrf, err := identifier()
	if err != nil {
		fail(w, 500, err)
		return
	}
	issuedAt := time.Now()
	if err := a.saveSession(r.Context(), token, session{
		realm:        realm,
		userID:       user.ID,
		passwordHash: state.PasswordHashes[user.ID],
		csrf:         csrf,
		expires:      issuedAt.Add(8 * time.Hour),
	}, issuedAt); err != nil {
		fail(w, 500, err)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: realm.cookieName(), Value: token, Path: "/", MaxAge: 28800, HttpOnly: true, Secure: a.options.SecureCookie, SameSite: http.SameSiteStrictMode})
	w.Header().Set("Cache-Control", "no-store")
	setupRequired := user.Admin && state.SecurityPolicy.RequireAdminMFA && !mfaEnabled
	write(w, 200, map[string]any{
		"CSRF":               csrf,
		"User":               user,
		"MustChangePassword": user.MustChangePassword,
		"MFAEnabled":         mfaEnabled,
		"MFASetupRequired":   setupRequired,
	})
}

func (a *app) readMyMFA(w http.ResponseWriter, r *http.Request) {
	user := principal(r)
	a.mfaHandler.ReadMyMFA(w, r, user.ID, user.Admin)
}

func (a *app) setupMyMFA(w http.ResponseWriter, r *http.Request) {
	user := principal(r)
	a.mfaHandler.SetupMyMFA(w, r, user.ID, user.Username)
}

func (a *app) confirmMyMFA(w http.ResponseWriter, r *http.Request) {
	a.mfaHandler.ConfirmMyMFA(w, r, principal(r).ID)
}

func (a *app) disableMyMFA(w http.ResponseWriter, r *http.Request) {
	user := principal(r)
	a.mfaHandler.DisableMyMFA(w, r, user.ID, user.Admin, clientIP(r, a.options.TrustedProxies))
}

func (a *app) rotateMyRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	a.mfaHandler.RotateMyRecoveryCodes(w, r, principal(r).ID, clientIP(r, a.options.TrustedProxies))
}

func (a *app) resetUserMFA(w http.ResponseWriter, r *http.Request) {
	a.mfaHandler.ResetUserMFA(w, r, principal(r).ID, r.PathValue("id"))
}

func (a *app) readSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	a.mfaHandler.ReadSecurityPolicy(w, r, principal(r).ID)
}

func (a *app) saveSecurityPolicy(w http.ResponseWriter, r *http.Request) {
	a.mfaHandler.SaveSecurityPolicy(w, r, principal(r).ID)
}
