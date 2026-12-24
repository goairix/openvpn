package observability

import (
	"encoding/json"
	"io"
	"net/http"

	"github.com/goairix/openvpn/internal/application/observability/dto/command"
	obsapp "github.com/goairix/openvpn/internal/application/observability/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// AlertHandler serves alert webhook configuration and connectivity test endpoints.
type AlertHandler struct {
	svc *obsapp.AlertService
}

// NewAlertHandler constructs an AlertHandler.
func NewAlertHandler(svc *obsapp.AlertService) *AlertHandler {
	return &AlertHandler{svc: svc}
}

// Read handles GET /api/alerts.
func (h *AlertHandler) Read(w http.ResponseWriter, r *http.Request) {
	resp, err := h.svc.List(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Save handles PUT /api/alerts for the given authenticated actorID.
func (h *AlertHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) {
	var cmd command.SaveAlertsCommand
	if !decodeStrictJSON(w, r, &cmd) {
		return
	}
	resp, err := h.svc.Save(r.Context(), actorID, cmd)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Test handles POST /api/alerts/test.
func (h *AlertHandler) Test(w http.ResponseWriter, r *http.Request) {
	var cmd command.TestAlertCommand
	if !decodeStrictJSON(w, r, &cmd.AlertWebhookInput) {
		return
	}
	resp, err := h.svc.Test(r.Context(), cmd)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

func decodeStrictJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil || decoder.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
		return false
	}
	return true
}
