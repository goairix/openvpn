package access

import (
	"net/http"

	accessapp "github.com/goairix/openvpn/internal/application/access/service"
	accessmodel "github.com/goairix/openvpn/internal/domain/access/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// FQDNHandler serves FQDN DNS configuration, active resolution view, and manual refresh endpoints.
type FQDNHandler struct {
	svc *accessapp.FQDNResolverService
}

// NewFQDNHandler constructs an FQDNHandler.
func NewFQDNHandler(svc *accessapp.FQDNResolverService) *FQDNHandler {
	return &FQDNHandler{svc: svc}
}

// ReadConfig returns the current FQDN resolver settings.
func (h *FQDNHandler) ReadConfig(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.ReadConfig(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// SaveConfig validates and saves FQDN resolver settings.
func (h *FQDNHandler) SaveConfig(w http.ResponseWriter, r *http.Request, actorID string) {
	var input struct {
		DNSServers             []string
		RefreshIntervalSeconds int
		GraceSeconds           int
		EnableIPv6             bool
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	servers, err := accessapp.ParseDNSServerStrings(input.DNSServers)
	if err != nil {
		api.WriteError(w, sharederr.ErrValidation.WithMessage(err.Error()))
		return
	}
	cfg, err := h.svc.SaveConfig(r.Context(), actorID, accessmodel.FQDNConfig{
		DNSServers:             servers,
		RefreshIntervalSeconds: input.RefreshIntervalSeconds,
		GraceSeconds:           input.GraceSeconds,
		EnableIPv6:             input.EnableIPv6,
	})
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// ListResolutions returns all currently active / grace-retained domain-to-IP mappings.
func (h *FQDNHandler) ListResolutions(w http.ResponseWriter, r *http.Request) {
	rows, err := h.svc.ListResolutions(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	if rows == nil {
		rows = []accessmodel.FQDNResolution{}
	}
	api.WriteJSON(w, http.StatusOK, rows)
}

// Refresh triggers an immediate DNS lookup pass and dynamic policy sync.
func (h *FQDNHandler) Refresh(w http.ResponseWriter, r *http.Request, actorID string) {
	summary, err := h.svc.RefreshNow(r.Context(), actorID)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, summary)
}
