package observability

import (
	"net/http"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
	"github.com/goairix/openvpn/internal/interfaces/http/middleware"
)

// OverviewHandler serves GET /api/overview for the management console overview page.
type OverviewHandler struct {
	svc *obsapp.OverviewService
}

// NewOverviewHandler constructs an OverviewHandler.
func NewOverviewHandler(svc *obsapp.OverviewService) *OverviewHandler {
	return &OverviewHandler{svc: svc}
}

// Read handles GET /api/overview.
func (h *OverviewHandler) Read(w http.ResponseWriter, r *http.Request) {
	actor := middleware.Principal(r)
	view, err := h.svc.Read(r.Context(), actor, middleware.Permitted(actor, "POST /api/publish"))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}
