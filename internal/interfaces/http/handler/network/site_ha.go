package network

import (
	"net/http"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// SiteHAHandler serves dedicated access node HA overview, manual switch, and timing configuration endpoints.
type SiteHAHandler struct {
	svc *netapp.SiteHAService
}

// NewSiteHAHandler constructs a SiteHAHandler.
func NewSiteHAHandler(svc *netapp.SiteHAService) *SiteHAHandler {
	return &SiteHAHandler{svc: svc}
}

// Overview handles GET /api/sites/ha.
func (h *SiteHAHandler) Overview(w http.ResponseWriter, r *http.Request) {
	ov, err := h.svc.Overview(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, ov)
}

// Switch handles POST /api/sites/ha/{groupId}/switch and returns true when publish should follow.
func (h *SiteHAHandler) Switch(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input struct {
		TargetSiteID string
	}
	if !decodeStrictJSON(w, r, &input) {
		return false
	}
	if err := h.svc.ManualSwitch(r.Context(), actorID, r.PathValue("groupId"), input.TargetSiteID); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// SaveConfig handles PUT /api/sites/ha/config.
func (h *SiteHAHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) {
	var cfg netmodel.SiteHAConfig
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
