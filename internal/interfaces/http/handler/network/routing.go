package network

import (
	"net/http"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// RoutingHandler serves controlled Exit Node and Site-to-Site routing endpoints.
type RoutingHandler struct {
	svc *netapp.RoutingService
}

// NewRoutingHandler constructs a RoutingHandler.
func NewRoutingHandler(svc *netapp.RoutingService) *RoutingHandler {
	return &RoutingHandler{svc: svc}
}

// ReadExitNode handles GET /api/exit-node/config.
func (h *RoutingHandler) ReadExitNode(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.ReadExitNode(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// SaveExitNode handles PUT /api/exit-node/config, returning true when publish should follow.
func (h *RoutingHandler) SaveExitNode(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var cfg netmodel.ExitNodeConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return false
	}
	if _, err := h.svc.SaveExitNode(r.Context(), actorID, cfg); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// ListSiteRoutes handles GET /api/site-routes.
func (h *RoutingHandler) ListSiteRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := h.svc.ListSiteRoutes(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Routes": routes})
}

// SaveSiteRoute handles POST /api/site-routes and PUT /api/site-routes/{id}, returning true when publish should follow.
func (h *RoutingHandler) SaveSiteRoute(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var route netmodel.SiteRoute
	if !decodeStrictJSON(w, r, &route) {
		return false
	}
	if pathID := r.PathValue("id"); pathID != "" {
		route.ID = pathID
	}
	if _, err := h.svc.SaveSiteRoute(r.Context(), actorID, route); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// DeleteSiteRoute handles DELETE /api/site-routes/{id}, returning true when publish should follow.
func (h *RoutingHandler) DeleteSiteRoute(w http.ResponseWriter, r *http.Request, actorID string) bool {
	if err := h.svc.DeleteSiteRoute(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}
