// Package auth provides thin HTTP handlers for MFA, security policy, and OIDC endpoints.
package auth

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/goairix/openvpn/internal/application/auth/dto/command"
	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	authmodel "github.com/goairix/openvpn/internal/domain/auth/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// MFAChallengeCookieName is the HttpOnly cookie carrying a single-use MFA login challenge token.
const MFAChallengeCookieName = "openvpn_mfa_challenge"

// MFAHandler serves 2FA enrollment, recovery code rotation, challenge verification, and security policy endpoints.
type MFAHandler struct {
	svc          *authapp.MFAService
	secureCookie bool
}

// NewMFAHandler constructs an MFAHandler.
func NewMFAHandler(svc *authapp.MFAService, secureCookie bool) *MFAHandler {
	return &MFAHandler{
		svc:          svc,
		secureCookie: secureCookie,
	}
}

// SetChallengeCookie writes the HttpOnly SameSite=Lax MFA challenge cookie.
func (h *MFAHandler) SetChallengeCookie(w http.ResponseWriter, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     MFAChallengeCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(authapp.MFAChallengeTTL.Seconds()),
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearChallengeCookie expires the MFA challenge cookie.
func (h *MFAHandler) ClearChallengeCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     MFAChallengeCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.secureCookie,
		SameSite: http.SameSiteLaxMode,
	})
}

// VerifyChallenge verifies the cookie-bound MFA challenge and returns the authenticated userID on success.
func (h *MFAHandler) VerifyChallenge(
	w http.ResponseWriter,
	r *http.Request,
	realm authmodel.SessionRealm,
	clientIP string,
) (string, bool) {
	if origin := r.Header.Get("Origin"); origin != "" && origin != "https://"+r.Host && origin != "http://"+r.Host {
		api.WriteError(w, sharederr.ErrForbidden.WithMessage("请求来源不匹配"))
		return "", false
	}
	cookie, err := r.Cookie(MFAChallengeCookieName)
	if err != nil || strings.TrimSpace(cookie.Value) == "" {
		api.WriteError(w, sharederr.ErrUnauthorized.WithMessage("两步验证会话已过期，请重新登录"))
		return "", false
	}
	var input struct{ Code string }
	if !decodeStrictJSON(w, r, &input) {
		return "", false
	}
	res, err := h.svc.VerifyChallenge(r.Context(), command.VerifyMFAChallengeCommand{
		ChallengeToken: cookie.Value,
		Realm:          realm,
		ClientIP:       clientIP,
		Code:           input.Code,
	})
	if res.ClearChallengeCookie {
		h.ClearChallengeCookie(w)
	}
	if err != nil {
		api.WriteError(w, err)
		return "", false
	}
	return res.UserID, true
}

// ReadMyMFA handles GET /api/me/mfa.
func (h *MFAHandler) ReadMyMFA(w http.ResponseWriter, r *http.Request, userID string, isAdmin bool) {
	resp, err := h.svc.Status(r.Context(), userID, isAdmin)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// SetupMyMFA handles POST /api/me/mfa/setup.
func (h *MFAHandler) SetupMyMFA(w http.ResponseWriter, r *http.Request, userID, username string) {
	resp, err := h.svc.BeginSetup(r.Context(), userID, username)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// ConfirmMyMFA handles POST /api/me/mfa/confirm.
func (h *MFAHandler) ConfirmMyMFA(w http.ResponseWriter, r *http.Request, userID string) {
	var input struct{ Code string }
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	resp, err := h.svc.ConfirmSetup(r.Context(), userID, input.Code)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// DisableMyMFA handles POST /api/me/mfa/disable.
func (h *MFAHandler) DisableMyMFA(w http.ResponseWriter, r *http.Request, userID string, isAdmin bool, clientIP string) {
	var input struct{ Code string }
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	if err := h.svc.Disable(r.Context(), command.DisableMFACommand{
		UserID:   userID,
		IsAdmin:  isAdmin,
		ClientIP: clientIP,
		Code:     input.Code,
	}); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// RotateMyRecoveryCodes handles POST /api/me/mfa/recovery-codes.
func (h *MFAHandler) RotateMyRecoveryCodes(w http.ResponseWriter, r *http.Request, userID, clientIP string) {
	var input struct{ Code string }
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	resp, err := h.svc.RotateRecoveryCodes(r.Context(), command.RotateRecoveryCodesCommand{
		UserID:   userID,
		ClientIP: clientIP,
		Code:     input.Code,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// ResetUserMFA handles DELETE /api/users/{id}/mfa.
func (h *MFAHandler) ResetUserMFA(w http.ResponseWriter, r *http.Request, actorID, targetUserID string) {
	if err := h.svc.ResetUserMFA(r.Context(), actorID, targetUserID); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ReadSecurityPolicy handles GET /api/security/policy.
func (h *MFAHandler) ReadSecurityPolicy(w http.ResponseWriter, r *http.Request, actorID string) {
	resp, err := h.svc.ReadSecurityPolicy(r.Context(), actorID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// SaveSecurityPolicy handles PUT /api/security/policy.
func (h *MFAHandler) SaveSecurityPolicy(w http.ResponseWriter, r *http.Request, actorID string) {
	var cmd command.SaveSecurityPolicyCommand
	if !decodeStrictJSON(w, r, &cmd) {
		return
	}
	resp, err := h.svc.SaveSecurityPolicy(r.Context(), actorID, cmd)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
		return false
	}
	return true
}
