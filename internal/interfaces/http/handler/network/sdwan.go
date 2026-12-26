package network

import (
	"net/http"
	"strconv"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// SDWANHandler serves M10 mesh backbone, multi-exit profiles, PBR rules/simulation, and SLA failover endpoints.
type SDWANHandler struct {
	svc *netapp.SDWANService
}

// NewSDWANHandler constructs an SDWANHandler.
func NewSDWANHandler(svc *netapp.SDWANService) *SDWANHandler {
	return &SDWANHandler{svc: svc}
}

func (h *SDWANHandler) ReadMesh(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.ReadMesh(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

func (h *SDWANHandler) SaveMesh(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var cfg netmodel.MeshBackboneConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return false
	}
	if _, err := h.svc.SaveMesh(r.Context(), actorID, cfg); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

func (h *SDWANHandler) Topology(w http.ResponseWriter, r *http.Request) {
	view, err := h.svc.Topology(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, view)
}

func (h *SDWANHandler) ListExits(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListExitProfiles(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Exits": items})
}

func (h *SDWANHandler) SaveExit(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var ep netmodel.ExitProfile
	if !decodeStrictJSON(w, r, &ep) {
		return false
	}
	if pathID := r.PathValue("id"); pathID != "" {
		ep.ID = pathID
	}
	if _, err := h.svc.SaveExitProfile(r.Context(), actorID, ep); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

func (h *SDWANHandler) DeleteExit(w http.ResponseWriter, r *http.Request, actorID string) bool {
	if err := h.svc.DeleteExitProfile(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

func (h *SDWANHandler) ListPBRRules(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListEgressRules(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Rules": items})
}

func (h *SDWANHandler) SavePBRRule(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var rule netmodel.EgressRouteRule
	if !decodeStrictJSON(w, r, &rule) {
		return false
	}
	if pathID := r.PathValue("id"); pathID != "" {
		rule.ID = pathID
	}
	if _, err := h.svc.SaveEgressRule(r.Context(), actorID, rule); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

func (h *SDWANHandler) DeletePBRRule(w http.ResponseWriter, r *http.Request, actorID string) bool {
	if err := h.svc.DeleteEgressRule(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

func (h *SDWANHandler) SimulatePBR(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID string `json:"UserID"`
		Target string `json:"Target"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return
	}
	res, err := h.svc.SimulateEgress(r.Context(), req.UserID, req.Target)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

func (h *SDWANHandler) ReadSLAPolicy(w http.ResponseWriter, r *http.Request) {
	p, err := h.svc.ReadSLAPolicy(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, p)
}

func (h *SDWANHandler) SaveSLAPolicy(w http.ResponseWriter, r *http.Request, actorID string) {
	var p netmodel.SLAPolicy
	if !decodeStrictJSON(w, r, &p) {
		return
	}
	saved, err := h.svc.SaveSLAPolicy(r.Context(), actorID, p)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, saved)
}

func (h *SDWANHandler) ListLinkQuality(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	items, err := h.svc.ListLinkQuality(r.Context(), q.Get("gateway_id"), q.Get("kind"), limit)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Samples": items})
}

func (h *SDWANHandler) ListFailoverEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := h.svc.ListFailoverEvents(r.Context(), limit)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{"Events": items})
}

func (h *SDWANHandler) TriggerFailover(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var req struct {
		Scope  string `json:"Scope"`
		FromID string `json:"FromID"`
		ToID   string `json:"ToID"`
		Kind   string `json:"Kind"`
		Reason string `json:"Reason"`
	}
	if !decodeStrictJSON(w, r, &req) {
		return false
	}
	ev, err := h.svc.RecordFailover(r.Context(), actorID, req.Scope, req.FromID, req.ToID, req.Kind, req.Reason)
	if err != nil {
		api.WriteError(w, err)
		return false
	}
	api.WriteJSON(w, http.StatusOK, ev)
	return true
}
