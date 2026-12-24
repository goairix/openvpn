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

// DNSProxyHandler serves gateway private DNS proxy configuration and DNS audit log query endpoints.
type DNSProxyHandler struct {
	svc *obsapp.DNSProxyService
}

// NewDNSProxyHandler constructs a DNSProxyHandler.
func NewDNSProxyHandler(svc *obsapp.DNSProxyService) *DNSProxyHandler {
	return &DNSProxyHandler{svc: svc}
}

// ReadConfig handles GET /api/dns-proxy/config.
func (h *DNSProxyHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.ReadConfig(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// SaveConfig handles PUT /api/dns-proxy/config and returns true when policy publish should follow.
func (h *DNSProxyHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var input obsmodel.DNSProxyConfig
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&input); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的 DNS 代理配置"))
		return false
	}
	if _, err := h.svc.SaveConfig(r.Context(), actorID, input); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// Query handles GET /api/dns-logs.
func (h *DNSProxyHandler) Query(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := obsmodel.DNSQueryLogFilter{
		Action:   strings.TrimSpace(q.Get("action")),
		QName:    strings.TrimSpace(q.Get("qname")),
		UserID:   strings.TrimSpace(q.Get("userId")),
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
			api.WriteError(w, obserr.ErrInvalidTimeRange.WithMessage("起始时间格式无效"))
			return
		}
		filter.From = parsed.UTC()
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		parsed, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			api.WriteError(w, obserr.ErrInvalidTimeRange.WithMessage("结束时间格式无效"))
			return
		}
		filter.To = parsed.UTC()
	}
	page, err := h.svc.Query(r.Context(), filter)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, page)
}
