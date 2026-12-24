package auth

import (
	"context"
	"net/http"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// StepUpHandler serves personal and admin data-plane Step-Up re-authentication endpoints.
type StepUpHandler struct {
	svc *authapp.StepUpService
}

// NewStepUpHandler constructs a StepUpHandler.
func NewStepUpHandler(svc *authapp.StepUpService) *StepUpHandler {
	return &StepUpHandler{svc: svc}
}

// ReadMyStepUp handles GET /api/me/stepup.
func (h *StepUpHandler) ReadMyStepUp(w http.ResponseWriter, r *http.Request, userID string) {
	st, err := h.svc.Status(r.Context(), userID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, st)
}

// VerifyMyStepUp handles POST /api/me/stepup/verify, returning true when gateway publish should follow.
func (h *StepUpHandler) VerifyMyStepUp(w http.ResponseWriter, r *http.Request, user idmodel.User, clientIP string) bool {
	var input struct {
		Code     string
		Password string
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	st, err := h.svc.Verify(r.Context(), user, clientIP, input.Code, input.Password)
	if err != nil {
		api.WriteError(w, err)
		return false
	}
	api.WriteJSON(w, http.StatusOK, st)
	return true
}

// RevokeMyStepUp handles DELETE /api/me/stepup, returning true when gateway publish should follow.
func (h *StepUpHandler) RevokeMyStepUp(w http.ResponseWriter, r *http.Request, userID string) bool {
	if err := h.svc.RevokeSelf(r.Context(), userID); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// ForceRevokeUser handles DELETE /api/users/{id}/stepup, returning true when gateway publish should follow.
func (h *StepUpHandler) ForceRevokeUser(w http.ResponseWriter, r *http.Request, actor idmodel.User, targetUserID string) bool {
	if err := h.svc.ForceRevokeUser(r.Context(), actor, targetUserID); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// RevokeUserSilent invalidates active Step-Up passes on account security lifecycle events.
func (h *StepUpHandler) RevokeUserSilent(ctx context.Context, userID, actorID string) {
	if h == nil || h.svc == nil {
		return
	}
	h.svc.RevokeSilent(ctx, userID, actorID)
}
