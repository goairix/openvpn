package network

import (
	"net/http"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// ManagedProxyHandler serves managed HTTP CONNECT / SOCKS5 proxy settings and self-service portal info.
type ManagedProxyHandler struct {
	svc *netapp.ManagedProxyService
}

// NewManagedProxyHandler constructs a ManagedProxyHandler.
func NewManagedProxyHandler(svc *netapp.ManagedProxyService) *ManagedProxyHandler {
	return &ManagedProxyHandler{svc: svc}
}

// ReadConfig handles GET /api/edge/proxy/config.
func (h *ManagedProxyHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.ReadConfig(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// SaveConfig handles PUT /api/edge/proxy/config.
func (h *ManagedProxyHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) {
	var cfg netmodel.ManagedProxyConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return
	}
	saved, err := h.svc.SaveConfig(r.Context(), actorID, cfg)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, saved)
}

// PersonalInfo handles GET /api/me/proxy.
func (h *ManagedProxyHandler) PersonalInfo(w http.ResponseWriter, r *http.Request, userID string) {
	info, err := h.svc.PersonalInfo(r.Context(), userID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, info)
}
