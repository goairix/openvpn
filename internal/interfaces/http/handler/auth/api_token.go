package auth

import (
	"encoding/json"
	"io"
	"net/http"

	authapp "github.com/goairix/openvpn/internal/application/auth/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// APITokenHandler serves Service Account token management and personal CLI sync token endpoints.
type APITokenHandler struct {
	svc *authapp.APITokenService
}

// NewAPITokenHandler constructs an APITokenHandler.
func NewAPITokenHandler(svc *authapp.APITokenService) *APITokenHandler {
	return &APITokenHandler{svc: svc}
}

// ListServiceAccounts handles GET /api/tokens.
func (h *APITokenHandler) ListServiceAccounts(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListServiceAccounts(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, items)
}

// CreateServiceAccount handles POST /api/tokens.
func (h *APITokenHandler) CreateServiceAccount(w http.ResponseWriter, r *http.Request, actorID string) {
	var body struct {
		Name          string           `json:"Name"`
		Modules       []idmodel.Module `json:"Modules"`
		ExpiresInDays int              `json:"ExpiresInDays"`
		ReadOnly      bool             `json:"ReadOnly"`
	}
	if !decodeTokenJSON(w, r, &body) {
		return
	}
	issued, err := h.svc.CreateServiceAccount(r.Context(), actorID, body.Name, body.Modules, body.ExpiresInDays, body.ReadOnly)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, issued)
}

// RotateServiceAccount handles POST /api/tokens/{id}/rotate.
func (h *APITokenHandler) RotateServiceAccount(w http.ResponseWriter, r *http.Request, actorID, id string) {
	issued, err := h.svc.RotateServiceAccount(r.Context(), actorID, id)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, issued)
}

// RevokeServiceAccount handles DELETE /api/tokens/{id}.
func (h *APITokenHandler) RevokeServiceAccount(w http.ResponseWriter, r *http.Request, actorID, id string) {
	if err := h.svc.RevokeServiceAccount(r.Context(), actorID, id); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ListPersonal handles GET /api/me/tokens.
func (h *APITokenHandler) ListPersonal(w http.ResponseWriter, r *http.Request, userID string) {
	items, err := h.svc.ListPersonalTokens(r.Context(), userID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, items)
}

// CreatePersonal handles POST /api/me/tokens.
func (h *APITokenHandler) CreatePersonal(w http.ResponseWriter, r *http.Request, userID string) {
	var body struct {
		Name          string `json:"Name"`
		ExpiresInDays int    `json:"ExpiresInDays"`
	}
	if !decodeTokenJSON(w, r, &body) {
		return
	}
	issued, err := h.svc.CreatePersonalToken(r.Context(), userID, body.Name, body.ExpiresInDays)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, issued)
}

// RevokePersonal handles DELETE /api/me/tokens/{id}.
func (h *APITokenHandler) RevokePersonal(w http.ResponseWriter, r *http.Request, userID, id string) {
	if err := h.svc.RevokePersonalToken(r.Context(), userID, id); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

func decodeTokenJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
		return false
	}
	return true
}
