package observability

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// ServiceLogHandler serves GET /api/service-logs and GET /api/service-logs/download for super administrators.
type ServiceLogHandler struct {
	svc *obsapp.ServiceLogService
}

// NewServiceLogHandler constructs a ServiceLogHandler.
func NewServiceLogHandler(svc *obsapp.ServiceLogService) *ServiceLogHandler {
	return &ServiceLogHandler{svc: svc}
}

func parseServiceLogQuery(r *http.Request) obsmodel.ServiceLogQuery {
	q := r.URL.Query()
	lines, _ := strconv.Atoi(strings.TrimSpace(q.Get("lines")))
	return obsmodel.ServiceLogQuery{
		Service: q.Get("service"),
		Lines:   lines,
		Since:   q.Get("since"),
		Level:   q.Get("level"),
		Query:   q.Get("q"),
	}
}

// Read handles GET /api/service-logs.
func (h *ServiceLogHandler) Read(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.Read(r.Context(), parseServiceLogQuery(r))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Download handles GET /api/service-logs/download, returning filtered redacted log lines as a .log attachment.
func (h *ServiceLogHandler) Download(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.Read(r.Context(), parseServiceLogQuery(r))
	if err != nil {
		api.WriteError(w, err)
		return
	}
	body := h.svc.FormatPlainText(res)
	filename := fmt.Sprintf("%s-%s.log", res.Service, time.Now().UTC().Format("20060102-150405"))
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}
