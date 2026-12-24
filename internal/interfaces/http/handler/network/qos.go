package network

import (
	"net/http"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// QoSHandler serves GET/PUT /api/qos endpoints.
type QoSHandler struct {
	svc *netapp.QoSService
}

// NewQoSHandler constructs a QoSHandler.
func NewQoSHandler(svc *netapp.QoSService) *QoSHandler {
	return &QoSHandler{svc: svc}
}

// Read handles GET /api/qos.
func (h *QoSHandler) Read(w http.ResponseWriter, r *http.Request) {
	policy, err := h.svc.Read(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, policy)
}

// Save handles PUT /api/qos and returns true when gateway policy publish should follow.
func (h *QoSHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var policy netmodel.QoSPolicy
	if !decodeStrictJSON(w, r, &policy) {
		return false
	}
	if err := h.svc.Save(r.Context(), actorID, policy); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}
