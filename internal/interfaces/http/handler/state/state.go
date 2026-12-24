// Package state provides thin HTTP handlers for module-scoped management state, personal VPN overview, and user detail views.
package state

import (
	"net/http"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// Handler serves GET /api/state, GET /api/me, and GET /api/users/{id}.
type Handler struct {
	svc *accessapp.PortalViewService
}

// NewHandler constructs a state Handler.
func NewHandler(svc *accessapp.PortalViewService) *Handler {
	return &Handler{svc: svc}
}

// ManagementState handles GET /api/state.
func (h *Handler) ManagementState(w http.ResponseWriter, r *http.Request) {
	actor := middleware.Principal(r)
	view, err := h.svc.ManagementState(r.Context(), actor, middleware.Permitted(actor, "POST /api/publish"))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

// MyVPN handles GET /api/me.
func (h *Handler) MyVPN(w http.ResponseWriter, r *http.Request) {
	view, err := h.svc.MyVPN(r.Context(), middleware.Principal(r))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

// UserDetail handles GET /api/users/{id}.
func (h *Handler) UserDetail(w http.ResponseWriter, r *http.Request) {
	view, err := h.svc.UserDetail(r.Context(), middleware.Principal(r), r.PathValue("id"))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}
