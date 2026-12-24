// Package network provides thin HTTP handlers for OpenVPN, WireGuard, and Site endpoints.
package network

import (
	"encoding/json"
	"io"
	"net/http"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// OpenVPNHandler serves OpenVPN configuration preview and apply endpoints.
type OpenVPNHandler struct {
	svc *netapp.OpenVPNConfigService
}

// NewOpenVPNHandler constructs an OpenVPNHandler.
func NewOpenVPNHandler(svc *netapp.OpenVPNConfigService) *OpenVPNHandler {
	return &OpenVPNHandler{svc: svc}
}

// Preview handles POST /api/config/preview.
func (h *OpenVPNHandler) Preview(w http.ResponseWriter, r *http.Request) {
	var cfg netmodel.OpenVPNConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return
	}
	resp, err := h.svc.Preview(r.Context(), cfg)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, resp)
}

// Save handles PUT /api/config.
func (h *OpenVPNHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) {
	var cfg netmodel.OpenVPNConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return
	}
	if err := h.svc.Save(r.Context(), actorID, r.Header.Get("X-Config-Revision"), cfg); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// WireGuardHandler serves WireGuard instance configuration endpoints.
type WireGuardHandler struct {
	svc *netapp.WireGuardConfigService
}

// NewWireGuardHandler constructs a WireGuardHandler.
func NewWireGuardHandler(svc *netapp.WireGuardConfigService) *WireGuardHandler {
	return &WireGuardHandler{svc: svc}
}

// Read handles GET /api/wireguard.
func (h *WireGuardHandler) Read(w http.ResponseWriter, r *http.Request) {
	cfg, err := h.svc.Read(r.Context())
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, cfg)
}

// Save parses and persists WireGuard config, returning true when publish should follow.
func (h *WireGuardHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var cfg netmodel.WireGuardConfig
	if !decodeStrictJSON(w, r, &cfg) {
		return false
	}
	if err := h.svc.Save(r.Context(), actorID, cfg); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// RotatePSK handles POST /api/wireguard/psk/rotate, returning true when publish should follow.
func (h *WireGuardHandler) RotatePSK(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var req struct {
		DeviceID string `json:"DeviceID"`
	}
	if r.Body != nil {
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&req); err != nil && err != io.EOF {
			api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
			return false
		}
	}
	if _, err := h.svc.RotatePSK(r.Context(), actorID, req.DeviceID); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// SiteHandler serves site create/update/delete endpoints.
type SiteHandler struct {
	svc *netapp.SiteService
}

// NewSiteHandler constructs a SiteHandler.
func NewSiteHandler(svc *netapp.SiteService) *SiteHandler {
	return &SiteHandler{svc: svc}
}

// Save creates or updates a site, returning true when publish should follow.
func (h *SiteHandler) Save(w http.ResponseWriter, r *http.Request, actorID string) bool {
	var site netmodel.Site
	if !decodeStrictJSON(w, r, &site) {
		return false
	}
	site.ID = r.PathValue("id")
	if _, err := h.svc.Save(r.Context(), actorID, site); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
}

// Delete marks a site deleted, returning true when cleanup & publish should follow.
func (h *SiteHandler) Delete(w http.ResponseWriter, r *http.Request, actorID string) bool {
	if err := h.svc.Delete(r.Context(), actorID, r.PathValue("id")); err != nil {
		api.WriteError(w, err)
		return false
	}
	return true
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
