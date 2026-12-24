package access

import (
	"net/http"
	"time"

	"github.com/goairix/openvpn/internal/application/access/dto/command"
	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// SimulateHandler serves POST /api/policy/simulate.
type SimulateHandler struct {
	svc *accessapp.SimulateService
}

// NewSimulateHandler constructs a SimulateHandler.
func NewSimulateHandler(svc *accessapp.SimulateService) *SimulateHandler {
	return &SimulateHandler{svc: svc}
}

// Simulate executes a read-only access simulation with role-scoped field clipping.
func (h *SimulateHandler) Simulate(
	w http.ResponseWriter,
	r *http.Request,
	callerIsSuper bool,
	callerCanAccounts bool,
) {
	var input struct {
		UserID   string
		TargetIP string
		Protocol string
		Port     uint16
		At       *time.Time
		SourceIP string
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	res, err := h.svc.Simulate(r.Context(), command.SimulatePolicyCommand{
		UserID:            input.UserID,
		TargetIP:          input.TargetIP,
		Protocol:          input.Protocol,
		Port:              input.Port,
		At:                input.At,
		SourceIP:          input.SourceIP,
		CallerIsSuper:     callerIsSuper,
		CallerCanAccounts: callerCanAccounts,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, res)
}
