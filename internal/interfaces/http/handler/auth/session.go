package auth

import (
	"net/http"
	"net/netip"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// SessionHandler serves login, TOTP login completion, session status, logout, and own-password change endpoints.
type SessionHandler struct {
	flow           *authapp.AuthFlowService
	mfaHandler     *MFAHandler
	secureCookie   bool
	trustedProxies []netip.Prefix
}

// NewSessionHandler constructs a SessionHandler.
func NewSessionHandler(
	flow *authapp.AuthFlowService,
	mfaHandler *MFAHandler,
	secureCookie bool,
	trustedProxies []netip.Prefix,
) *SessionHandler {
	return &SessionHandler{
		flow:           flow,
		mfaHandler:     mfaHandler,
		secureCookie:   secureCookie,
		trustedProxies: trustedProxies,
	}
}

// Login handles POST /api/session.
func (h *SessionHandler) Login(w http.ResponseWriter, r *http.Request) {
	if !middleware.ValidateSameOrigin(r) {
		api.WriteError(w, sharederr.ErrForbidden.WithMessage("请求来源不匹配"))
		return
	}
	var input struct {
		Username string
		Password string
		Source   string
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	realm := middleware.RequestRealm(r)
	clientIP := middleware.ClientIP(r, h.trustedProxies)
	res, err := h.flow.Login(r.Context(), realm, input.Username, input.Password, input.Source, clientIP)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if res.MFARequired {
		h.mfaHandler.SetChallengeCookie(w, res.ChallengeToken)
		api.WriteJSON(w, http.StatusOK, map[string]any{"MFARequired": true})
		return
	}
	h.writeSessionCookie(w, res.Session)
}

// VerifyTOTP handles POST /api/session/totp.
func (h *SessionHandler) VerifyTOTP(w http.ResponseWriter, r *http.Request) {
	realm := middleware.RequestRealm(r)
	clientIP := middleware.ClientIP(r, h.trustedProxies)
	userID, ok := h.mfaHandler.VerifyChallenge(w, r, realm, clientIP)
	if !ok {
		return
	}
	sess, err := h.flow.CompleteMFALogin(r.Context(), realm, userID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeSessionCookie(w, sess)
}

// GetSession handles GET /api/session.
func (h *SessionHandler) GetSession(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionContext(r)
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"CSRF":               sess.CSRF,
		"User":               sess.User,
		"MustChangePassword": sess.MustChangePassword,
		"MFAEnabled":         sess.MFAEnabled,
		"MFASetupRequired":   sess.MFASetupRequired,
	})
}

// Logout handles DELETE /api/session.
func (h *SessionHandler) Logout(w http.ResponseWriter, r *http.Request) {
	sess := middleware.SessionContext(r)
	if err := h.flow.Logout(r.Context(), sess.Token); err != nil {
		api.WriteError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     middleware.RequestRealm(r).CookieName(),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ChangeOwnPassword handles PUT /api/me/password.
func (h *SessionHandler) ChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	var input struct {
		CurrentPassword string
		NewPassword     string
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	realm := middleware.RequestRealm(r)
	clientIP := middleware.ClientIP(r, h.trustedProxies)
	res, err := h.flow.ChangeOwnPassword(
		r.Context(),
		realm,
		middleware.Principal(r),
		input.CurrentPassword,
		input.NewPassword,
		clientIP,
	)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     realm.CookieName(),
		Value:    res.SessionToken,
		Path:     "/",
		MaxAge:   28800,
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"CSRF": res.CSRF,
		"User": res.User,
	})
}

func (h *SessionHandler) writeSessionCookie(w http.ResponseWriter, sess authapp.AuthenticatedSession) {
	http.SetCookie(w, &http.Cookie{
		Name:     sess.Realm.CookieName(),
		Value:    sess.Token,
		Path:     "/",
		MaxAge:   28800,
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteStrictMode,
	})
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"CSRF":               sess.CSRF,
		"User":               sess.User,
		"MustChangePassword": sess.MustChangePassword,
		"MFAEnabled":         sess.MFAEnabled,
		"MFASetupRequired":   sess.MFASetupRequired,
	})
}
