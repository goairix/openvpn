// Package gateway provides thin HTTP handlers for policy publication endpoints.
package gateway

import (
	"context"
	"net/http"

	gwapp "github.com/goairix/openvpn/internal/application/gateway/service"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// PublishHandler serves POST /api/publish.
type PublishHandler struct {
	coordinator *gwapp.PublishCoordinator
}

// NewPublishHandler constructs a PublishHandler.
func NewPublishHandler(coordinator *gwapp.PublishCoordinator) *PublishHandler {
	return &PublishHandler{coordinator: coordinator}
}

// Publish applies the latest desired policy to the gateway and returns 200 or 502.
func (h *PublishHandler) Publish(w http.ResponseWriter, r *http.Request) {
	if err := h.coordinator.Publish(r.Context()); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// PublishSilent triggers a best-effort policy publish after a response has already been written.
func (h *PublishHandler) PublishSilent(ctx context.Context) {
	if h == nil || h.coordinator == nil {
		return
	}
	_ = h.coordinator.Publish(ctx)
}
