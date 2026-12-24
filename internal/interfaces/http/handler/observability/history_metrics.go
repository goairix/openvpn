package observability

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/application/observability/dto/command"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obserr "github.com/goairix/openvpn/internal/domain/observability/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// HistoryMetricsHandler serves session history queries and cached Prometheus /metrics scrapes.
type HistoryMetricsHandler struct {
	svc *obsapp.HistoryMetricsService
}

// NewHistoryMetricsHandler constructs a HistoryMetricsHandler.
func NewHistoryMetricsHandler(svc *obsapp.HistoryMetricsService) *HistoryMetricsHandler {
	return &HistoryMetricsHandler{svc: svc}
}

// SessionHistory handles GET /api/sessions/history.
func (h *HistoryMetricsHandler) SessionHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := 1
	if raw := strings.TrimSpace(q.Get("page")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			page = min(parsed, 100000)
		}
	}
	pageSize := 20
	if raw := strings.TrimSpace(q.Get("pageSize")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed > 0 {
			pageSize = min(parsed, 100)
		}
	}
	var from, to time.Time
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			api.WriteError(w, obserr.ErrInvalidTimeRange.WithMessage("起始时间格式无效"))
			return
		}
		from = parsed.UTC()
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			api.WriteError(w, obserr.ErrInvalidTimeRange.WithMessage("结束时间格式无效"))
			return
		}
		to = parsed.UTC()
	}
	resp, err := h.svc.QueryHistory(r.Context(), command.SessionHistoryQueryCommand{
		Protocol: q.Get("protocol"),
		UserID:   q.Get("userId"),
		From:     from,
		To:       to,
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// MetricsHandler returns an HTTP handler serving cached Prometheus exposition format 0.0.4 metrics
// with optional constant-time Bearer token authentication and zero per-scrape gateway RPC calls.
func (h *HistoryMetricsHandler) MetricsHandler(bearerToken string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if bearerToken != "" {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == r.Header.Get("Authorization") || subtle.ConstantTimeCompare([]byte(got), []byte(bearerToken)) != 1 {
				w.Header().Set("WWW-Authenticate", `Bearer realm="metrics"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}

		body := h.svc.RenderPrometheusMetrics()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write([]byte(body))
		}
	})
}
