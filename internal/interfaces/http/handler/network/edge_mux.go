package network

import (
	"net/http"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// EdgeMuxHandler serves port-443 TLS SNI multiplexer settings, passthrough routes, and live match tests.
type EdgeMuxHandler struct {
	svc *netapp.EdgeMuxService
}

// NewEdgeMuxHandler constructs an EdgeMuxHandler.
func NewEdgeMuxHandler(svc *netapp.EdgeMuxService) *EdgeMuxHandler {
	return &EdgeMuxHandler{svc: svc}
}

// ReadConfig handles GET /api/edge/sni-mux.
func (h *EdgeMuxHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.ReadConfig(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// SaveConfig handles PUT /api/edge/sni-mux, returning true when gateway publish should follow.
func (h *EdgeMuxHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var cfg netmodel.SNIMuxConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return false
	}
	if _, err := h.svc.SaveConfig(r.Context(), actorID, cfg); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// ListRoutes handles GET /api/edge/sni-routes.
func (h *EdgeMuxHandler) ListRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := h.svc.ListRoutes(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Routes": routes})
}

// SaveRoute handles POST /api/edge/sni-routes and PUT /api/edge/sni-routes/{id}.
func (h *EdgeMuxHandler) SaveRoute(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var route netmodel.TLSPassthroughRoute
	if !decodeStrictJSON(w, r, &route) {
		return false
	}
	if pathID := r.PathValue("id"); pathID != "" {
		route.ID = pathID
	}
	if _, err := h.svc.SaveRoute(r.Context(), actorID, route); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// DeleteRoute handles DELETE /api/edge/sni-routes/{id}.
func (h *EdgeMuxHandler) DeleteRoute(w http.ResponseWriter, r *http.Request, actorID string) bool {
	if err := h.svc.DeleteRoute(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// TestSNI handles POST /api/edge/sni-mux/test.
func (h *EdgeMuxHandler) TestSNI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SNIHost string `json:"SNIHost"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	res, err := h.svc.TestSNI(r.Context(), req.SNIHost)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}
