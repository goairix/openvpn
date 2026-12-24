package observability

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// AnomalyHandler serves security anomaly queries, resolution/unisolation, and policy configuration endpoints.
type AnomalyHandler struct {
	svc *obsapp.AnomalyService
}

// NewAnomalyHandler constructs an AnomalyHandler.
func NewAnomalyHandler(svc *obsapp.AnomalyService) *AnomalyHandler {
	return &AnomalyHandler{svc: svc}
}

// List handles GET /api/anomalies.
func (h *AnomalyHandler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			page = min(parsed, 100000)
		}
	}
	pageSize := 30
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			pageSize = min(parsed, 200)
		}
	}
	resp, err := h.svc.Query(r.Context(), obsmodel.AnomalyFilter{
		Status:   strings.TrimSpace(q.Get("status")),
		RuleKind: strings.TrimSpace(q.Get("ruleKind")),
		UserID:   strings.TrimSpace(q.Get("userId")),
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Resolve handles POST /api/anomalies/{id}/resolve.
func (h *AnomalyHandler) Resolve(w http.ResponseWriter, r *http.Request, actorID, id string) {
	var input struct {
		Status    string
		Comment   string
		Unisolate bool
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的异常处置请求"))
		return
	}
	updated, err := h.svc.Resolve(r.Context(), actorID, id, input.Status, input.Comment, input.Unisolate)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, updated)
}

// ReadPolicy handles GET /api/anomalies/policy.
func (h *AnomalyHandler) ReadPolicy(w http.ResponseWriter, r *http.Request) {
	pol, err := h.svc.ReadPolicy(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, pol)
}

// SavePolicy handles PUT /api/anomalies/policy.
func (h *AnomalyHandler) SavePolicy(w http.ResponseWriter, r *http.Request, actorID string) {
	var input obsmodel.AnomalyPolicy
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的异常检测策略"))
		return
	}
	saved, err := h.svc.SavePolicy(r.Context(), actorID, input)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, saved)
}
