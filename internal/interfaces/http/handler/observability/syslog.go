package observability

import (
	"encoding/json"
	"io"
	"net/http"

	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	obsmodel "github.com/goairix/openvpn/internal/domain/observability/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// SyslogHandler serves RFC 5424 SIEM Syslog configuration and connectivity probe endpoints.
type SyslogHandler struct {
	svc *obsapp.SyslogService
}

// NewSyslogHandler constructs a SyslogHandler.
func NewSyslogHandler(svc *obsapp.SyslogService) *SyslogHandler {
	return &SyslogHandler{svc: svc}
}

// Read handles GET /api/syslog.
func (h *SyslogHandler) Read(w http.ResponseWriter, r *http.Request) {
	res, err := h.svc.ReadStatus(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Save handles PUT /api/syslog.
func (h *SyslogHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) {
	var cfg obsmodel.SyslogConfig
	if !decodeSyslogJSON(w, r, &cfg) {
		return
	}
	res, err := h.svc.SaveConfig(r.Context(), actorID, cfg)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}

// Test handles POST /api/syslog/test.
func (h *SyslogHandler) Test(w http.ResponseWriter, r *http.Request) {
	var cfg obsmodel.SyslogConfig
	if !decodeSyslogJSON(w, r, &cfg) {
		return
	}
	latencyMs, err := h.svc.Test(r.Context(), cfg)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, map[string]any{
		"OK":        true,
		"LatencyMs": latencyMs,
	})
}

func decodeSyslogJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil || dec.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的 Syslog 配置请求"))
		return false
	}
	return true
}
