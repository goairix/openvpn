// Package identity provides thin HTTP handlers for account lifecycle, RBAC, password, and directory endpoints.
package identity

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/goairix/openvpn/internal/application/identity/dto/command"
	idapp "github.com/goairix/openvpn/internal/application/identity/service"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// AccountHandler serves account CRUD, role/module grant, and password reset endpoints.
type AccountHandler struct {
	svc *idapp.AccountService
}

// NewAccountHandler constructs an AccountHandler.
func NewAccountHandler(svc *idapp.AccountService) *AccountHandler {
	return &AccountHandler{svc: svc}
}

// Create handles POST /api/users.
func (h *AccountHandler) Create(w http.ResponseWriter, r *http.Request, actorID string) {
	var input struct {
		Username           string
		DisplayName        string
		Password           string
		MustChangePassword bool
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	user, err := h.svc.CreateAccount(r.Context(), actorID, command.CreateAccountCommand{
		Username:           input.Username,
		DisplayName:        input.DisplayName,
		Password:           input.Password,
		MustChangePassword: input.MustChangePassword,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusCreated, user)
}

// Update handles PATCH /api/users/{id}.
func (h *AccountHandler) Update(w http.ResponseWriter, r *http.Request, actor valueobject.Actor, targetID string) {
	var input struct {
		Enabled *bool
		Admin   *bool
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	if err := h.svc.UpdateAccount(r.Context(), actor, targetID, command.UpdateAccountCommand{
		Enabled: input.Enabled,
		Admin:   input.Admin,
	}); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// SetAdminModules handles PUT /api/users/{id}/modules.
func (h *AccountHandler) SetAdminModules(w http.ResponseWriter, r *http.Request, actor valueobject.Actor, targetID string) {
	var input struct {
		Modules []idmodel.Module
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	if err := h.svc.SetAdminModules(r.Context(), actor, targetID, input.Modules); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// ResetPassword handles PUT /api/users/{id}/password.
func (h *AccountHandler) ResetPassword(w http.ResponseWriter, r *http.Request, actorID, targetID string) {
	var input struct {
		Password           string
		MustChangePassword bool
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	if err := h.svc.ResetPassword(r.Context(), actorID, targetID, input.Password, input.MustChangePassword); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// Delete handles DELETE /api/users/{id}.
func (h *AccountHandler) Delete(w http.ResponseWriter, r *http.Request, actorID, targetID string) {
	if err := h.svc.DeleteUser(r.Context(), actorID, targetID); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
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
