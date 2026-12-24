package access

import (
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// GrantHandler serves resource grant add and revoke endpoints.
type GrantHandler struct {
	svc *accessapp.GrantService
}

// NewGrantHandler constructs a GrantHandler.
func NewGrantHandler(svc *accessapp.GrantService) *GrantHandler {
	return &GrantHandler{svc: svc}
}

// Add parses and persists a resource grant, returning true when publish should follow.
func (h *GrantHandler) Add(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input struct {
		Kind       accessmodel.SubjectKind
		SubjectID  string
		TargetKind accessmodel.TargetKind
		ResourceID string
		ExpiresAt  *time.Time
		Condition  *accessmodel.AccessCondition
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	if err := h.svc.Add(r.Context(), actorID, command.AddGrantCommand{
		Kind:       input.Kind,
		SubjectID:  input.SubjectID,
		TargetKind: input.TargetKind,
		ResourceID: input.ResourceID,
		ExpiresAt:  input.ExpiresAt,
		Condition:  input.Condition,
	}); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// Revoke removes one resource grant, returning true when publish should follow.
func (h *GrantHandler) Revoke(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input struct {
		Kind       accessmodel.SubjectKind
		SubjectID  string
		TargetKind accessmodel.TargetKind
		ResourceID string
		ExpiresAt  *time.Time
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	if err := h.svc.Revoke(r.Context(), actorID, command.RevokeGrantCommand{
		Kind:       input.Kind,
		SubjectID:  input.SubjectID,
		TargetKind: input.TargetKind,
		ResourceID: input.ResourceID,
	}); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// SetUserResources replaces a user's direct resource grants, returning true when publish should follow.
func (h *GrantHandler) SetUserResources(w http.ResponseWriter, r *http.Request, actorID, userID string) bool {
	var input struct {
		ResourceIDs []string
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	if err := h.svc.SetUserResources(r.Context(), actorID, userID, input.ResourceIDs); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}
