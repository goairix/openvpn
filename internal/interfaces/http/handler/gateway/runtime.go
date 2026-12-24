package gateway

import (
	"encoding/json"
	"io"
	"net/http"

	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	gwmodel "github.com/goairix/openvpn/internal/domain/gateway/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// RuntimeHandler serves live OpenVPN session, WireGuard peer, site status, disconnect, and diagnostic endpoints.
type RuntimeHandler struct {
	svc *gwapp.RuntimeService
}

// NewRuntimeHandler constructs a RuntimeHandler.
func NewRuntimeHandler(svc *gwapp.RuntimeService) *RuntimeHandler {
	return &RuntimeHandler{svc: svc}
}

// LiveSessions handles GET /api/sessions.
func (h *RuntimeHandler) LiveSessions(w http.ResponseWriter, r *http.Request) {
	status, err := h.svc.LiveSessions(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, status)
}

// WireGuardPeers handles GET /api/wireguard/peers.
func (h *RuntimeHandler) WireGuardPeers(w http.ResponseWriter, r *http.Request) {
	status, err := h.svc.WireGuardPeers(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, status)
}

// SitesStatus handles GET /api/sites.
func (h *RuntimeHandler) SitesStatus(w http.ResponseWriter, r *http.Request) {
	status, err := h.svc.SitesStatus(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, status)
}

// DisconnectSession handles POST /api/sessions/disconnect.
func (h *RuntimeHandler) DisconnectSession(w http.ResponseWriter, r *http.Request, actorID string) {
	var target gwmodel.SessionTarget
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&target); err != nil || decoder.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
		return
	}
	if err := h.svc.DisconnectSession(r.Context(), actorID, target); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// Diagnostics handles GET /api/diagnostics.
func (h *RuntimeHandler) Diagnostics(w http.ResponseWriter, r *http.Request) {
	diag, err := h.svc.Diagnostics(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, diag)
}
