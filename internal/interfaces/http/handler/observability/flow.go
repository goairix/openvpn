package observability

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obserr "github.com/goairix/openvpn/internal/domain/observability/errors"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// FlowHandler serves flow log query, CSV export, and flow audit configuration endpoints.
type FlowHandler struct {
	svc *obsapp.FlowLogService
}

// NewFlowHandler constructs a FlowHandler.
func NewFlowHandler(svc *obsapp.FlowLogService) *FlowHandler {
	return &FlowHandler{svc: svc}
}

func parseFlowFilter(r *http.Request) (obsmodel.FlowLogFilter, error) {
	q := r.URL.Query()
	filter := obsmodel.FlowLogFilter{
		Action:   strings.TrimSpace(q.Get("action")),
		Protocol: strings.TrimSpace(q.Get("protocol")),
		UserID:   strings.TrimSpace(q.Get("userId")),
		DstIP:    strings.TrimSpace(q.Get("dstIp")),
		Page:     1,
		PageSize: 50,
	}
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			filter.Page = min(parsed, 100000)
		}
	}
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			filter.PageSize = min(parsed, 200)
		}
	}
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return obsmodel.FlowLogFilter{}, obserr.ErrInvalidTimeRange.WithMessage("起始时间格式无效")
		}
		filter.From = parsed.UTC()
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return obsmodel.FlowLogFilter{}, obserr.ErrInvalidTimeRange.WithMessage("结束时间格式无效")
		}
		filter.To = parsed.UTC()
	}
	return filter, nil
}

// Query handles GET /api/flow-logs.
func (h *FlowHandler) Query(w http.ResponseWriter, r *http.Request) {
	filter, err := parseFlowFilter(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	page, err := h.svc.Query(r.Context(), filter)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, page)
}

// Export handles GET /api/flow-logs/export.
func (h *FlowHandler) Export(w http.ResponseWriter, r *http.Request) {
	filter, err := parseFlowFilter(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	data, err := h.svc.ExportCSV(r.Context(), filter)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="vpn-flow-logs.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// ReadConfig handles GET /api/flow-audit/config.
func (h *FlowHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.ReadConfig(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// SaveConfig handles PUT /api/flow-audit/config and returns true when policy publish should follow.
func (h *FlowHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input obsmodel.FlowAuditConfig
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的流量审计配置"))
		return false
	}
	if _, err := h.svc.SaveConfig(r.Context(), actorID, input); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}
