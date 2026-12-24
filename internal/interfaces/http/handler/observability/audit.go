// Package observability provides thin HTTP handlers for audit, alerts, session history, and Prometheus metrics.
package observability

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/application/observability/dto/command"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obserr "github.com/goairix/openvpn/internal/domain/observability/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// AuditHandler serves audit log query and export endpoints.
type AuditHandler struct {
	svc *obsapp.AuditService
}

// NewAuditHandler constructs an AuditHandler.
func NewAuditHandler(svc *obsapp.AuditService) *AuditHandler {
	return &AuditHandler{svc: svc}
}

// Read handles GET /api/audit.
func (h *AuditHandler) Read(w http.ResponseWriter, r *http.Request) {
	page := 1
	if raw := strings.TrimSpace(r.URL.Query().Get("page")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			page = parsed
		}
	}
	pageSize := 20
	if raw := strings.TrimSpace(r.URL.Query().Get("pageSize")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			pageSize = min(parsed, 100)
		}
	}
	from, to, err := parseAuditWindow(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	resp, err := h.svc.Query(r.Context(), command.AuditQueryCommand{
		Actor:        r.URL.Query().Get("actor"),
		ActionPrefix: r.URL.Query().Get("action"),
		From:         from,
		To:           to,
		Query:        r.URL.Query().Get("q"),
		Page:         page,
		PageSize:     pageSize,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Export handles GET /api/audit/export.
func (h *AuditHandler) Export(w http.ResponseWriter, r *http.Request) {
	from, to, err := parseAuditWindow(r)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	resp, err := h.svc.Export(r.Context(), command.AuditExportCommand{
		Actor:        r.URL.Query().Get("actor"),
		ActionPrefix: r.URL.Query().Get("action"),
		From:         from,
		To:           to,
		Query:        r.URL.Query().Get("q"),
		Format:       r.URL.Query().Get("format"),
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	w.Header().Set("Content-Type", resp.ContentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+resp.Filename+`"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(resp.Body)
}

func parseAuditWindow(r *http.Request) (time.Time, time.Time, error) {
	q := r.URL.Query()
	var from, to time.Time
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return time.Time{}, time.Time{}, obserr.ErrInvalidTimeRange.WithMessage("起始时间格式无效，请使用 RFC3339 格式")
		}
		from = parsed.UTC()
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return time.Time{}, time.Time{}, obserr.ErrInvalidTimeRange.WithMessage("结束时间格式无效，请使用 RFC3339 格式")
		}
		to = parsed.UTC()
	}
	if !from.IsZero() && !to.IsZero() && from.After(to) {
		return time.Time{}, time.Time{}, obserr.ErrInvalidTimeRange.WithMessage("起始时间不能晚于结束时间")
	}
	return from, to, nil
}
