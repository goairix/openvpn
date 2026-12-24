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

// ClusterHandler serves super-admin multi-gateway group, node, mTLS cert bundle, probe, and retry publish endpoints.
type ClusterHandler struct {
	svc         *gwapp.GatewayClusterService
	coordinator *gwapp.PublishCoordinator
}

// NewClusterHandler constructs a ClusterHandler.
func NewClusterHandler(svc *gwapp.GatewayClusterService, coordinator *gwapp.PublishCoordinator) *ClusterHandler {
	return &ClusterHandler{svc: svc, coordinator: coordinator}
}

// Overview handles GET /api/gateways.
func (h *ClusterHandler) Overview(w http.ResponseWriter, r *http.Request) {
	ov, err := h.svc.Overview(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, ov)
}

// SaveGroup handles POST /api/gateway-groups and PUT /api/gateway-groups/{id}.
func (h *ClusterHandler) SaveGroup(w http.ResponseWriter, r *http.Request, actorID string) {
	var input gwmodel.GatewayGroup
	if !decodeClusterJSON(w, r, &input) {
		return
	}
	if pathID := r.PathValue("id"); pathID != "" {
		input.ID = pathID
	}
	saved, err := h.svc.SaveGroup(r.Context(), actorID, input)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, saved)
}

// DeleteGroup handles DELETE /api/gateway-groups/{id}.
func (h *ClusterHandler) DeleteGroup(w http.ResponseWriter, r *http.Request, actorID string) {
	if err := h.svc.DeleteGroup(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// SaveGateway handles POST /api/gateways and PUT /api/gateways/{id}.
func (h *ClusterHandler) SaveGateway(w http.ResponseWriter, r *http.Request, actorID string) {
	var input gwmodel.GatewayNode
	if !decodeClusterJSON(w, r, &input) {
		return
	}
	if pathID := r.PathValue("id"); pathID != "" {
		input.ID = pathID
	}
	saved, err := h.svc.SaveGateway(r.Context(), actorID, input)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, saved)
}

// DeleteGateway handles DELETE /api/gateways/{id}.
func (h *ClusterHandler) DeleteGateway(w http.ResponseWriter, r *http.Request, actorID string) {
	if err := h.svc.DeleteGateway(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// IssueBundle handles POST /api/gateways/{id}/bundle (returns one-time mTLS server cert & private key).
func (h *ClusterHandler) IssueBundle(w http.ResponseWriter, r *http.Request, actorID string) {
	var input struct {
		ExtraHosts []string
	}
	if r.Body != nil && r.ContentLength != 0 {
		if !decodeClusterJSON(w, r, &input) {
			return
		}
	}
	bundle, err := h.svc.IssueGatewayBundle(r.Context(), actorID, r.PathValue("id"), input.ExtraHosts)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	api.WriteJSON(w, http.StatusOK, bundle)
}

// TestGateway handles POST /api/gateways/{id}/test.
func (h *ClusterHandler) TestGateway(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.TestGateway(r.Context(), r.PathValue("id"))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// PublishGateway handles POST /api/gateways/{id}/publish (single-node retry).
func (h *ClusterHandler) PublishGateway(w http.ResponseWriter, r *http.Request) {
	gwID := r.PathValue("id")
	ov, err := h.svc.Overview(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	var target *gwmodel.GatewayNode
	for i := range ov.Gateways {
		if ov.Gateways[i].ID == gwID {
			target = &ov.Gateways[i]
			break
		}
	}
	if target == nil {
		api.WriteError(w, sharederr.ErrNotFound.WithMessage("未找到指定的网关节点"))
		return
	}
	tr, err := h.svc.TransportFor(r.Context(), *target)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	res := h.coordinator.PublishToGateway(r.Context(), target.ID, tr)
	errMsg := ""
	if res.Err != nil {
		errMsg = res.Err.Error()
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"GatewayID":      target.ID,
		"State":          res.State,
		"DesiredVersion": res.DesiredVersion,
		"AppliedVersion": res.Active.Version,
		"Error":          errMsg,
	})
}

func decodeClusterJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
		return false
	}
	return true
}
