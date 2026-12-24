// Package credential provides thin HTTP handlers for user VPN device and profile endpoints.
package credential

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	credapp "github.com/goairix/openvpn/internal/application/credential/service"
	sharederr "github.com/goairix/openvpn/internal/domain/shared/errors"
	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
	"github.com/goairix/openvpn/internal/interfaces/http/dto/response/api"
)

// DeviceHandler serves user self-service and admin device management endpoints.
type DeviceHandler struct {
	svc *credapp.DeviceService
}

// NewDeviceHandler constructs a DeviceHandler.
func NewDeviceHandler(svc *credapp.DeviceService) *DeviceHandler {
	return &DeviceHandler{svc: svc}
}

// ListMyDevices handles GET /api/me/devices.
func (h *DeviceHandler) ListMyDevices(w http.ResponseWriter, r *http.Request, userID string) {
	snap, err := h.svc.ListUserDevices(r.Context(), userID, true)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, snap)
}

// CreateOrDownloadMyDevice handles POST /api/me/devices.
func (h *DeviceHandler) CreateOrDownloadMyDevice(w http.ResponseWriter, r *http.Request, userID string) {
	var input struct {
		Protocol   valueobject.VPNProtocol
		DeviceID   string
		Name       string
		IncludeDNS bool
	}
	if !decodeStrictJSON(w, r, &input) {
		return
	}
	delivery, err := h.svc.IssueOrDownloadUserDevice(
		r.Context(),
		userID,
		input.Protocol,
		input.DeviceID,
		input.Name,
		input.IncludeDNS,
	)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	writeDelivery(w, delivery.Protocol, delivery.DeviceID, delivery.Profile)
}

// DownloadOpenVPNProfile handles POST /api/me/profile.
func (h *DeviceHandler) DownloadOpenVPNProfile(w http.ResponseWriter, r *http.Request, userID string) {
	var input struct {
		DeviceID string
		Name     string
	}
	if !decodeOptionalJSON(w, r, &input) {
		return
	}
	delivery, err := h.svc.IssueOrDownloadUserDevice(
		r.Context(),
		userID,
		valueobject.ProtocolOpenVPN,
		input.DeviceID,
		input.Name,
		false,
	)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	writeDelivery(w, valueobject.ProtocolOpenVPN, delivery.DeviceID, delivery.Profile)
}

// DownloadWireGuardProfile handles POST /api/me/wireguard/profile.
func (h *DeviceHandler) DownloadWireGuardProfile(w http.ResponseWriter, r *http.Request, userID string) {
	var input struct {
		DeviceID   string
		Name       string
		IncludeDNS bool
	}
	if !decodeOptionalJSON(w, r, &input) {
		return
	}
	delivery, err := h.svc.IssueOrDownloadUserDevice(
		r.Context(),
		userID,
		valueobject.ProtocolWireGuard,
		input.DeviceID,
		input.Name,
		input.IncludeDNS,
	)
	if err != nil {
		api.WriteError(w, err)
		return
	}
	writeDelivery(w, valueobject.ProtocolWireGuard, delivery.DeviceID, delivery.Profile)
}

// RevokeMyDevice handles DELETE /api/me/devices/{id}.
func (h *DeviceHandler) RevokeMyDevice(w http.ResponseWriter, r *http.Request, userID, deviceID string) {
	if err := h.svc.RevokeOwnDevice(r.Context(), userID, deviceID); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// RevokeMyWireGuard handles DELETE /api/me/wireguard/profile.
func (h *DeviceHandler) RevokeMyWireGuard(w http.ResponseWriter, r *http.Request, userID string) {
	if err := h.svc.RevokeAllOwnWireGuard(r.Context(), userID); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

// RevokeUserDevice handles DELETE /api/users/{id}/devices/{deviceId}.
func (h *DeviceHandler) RevokeUserDevice(w http.ResponseWriter, r *http.Request, actorID, targetUserID, deviceID string) {
	if err := h.svc.RevokeUserDeviceByAdmin(r.Context(), actorID, targetUserID, deviceID); err != nil {
		api.WriteError(w, err)
		return
	}
	api.WriteJSON(w, http.StatusOK, struct{}{})
}

func writeDelivery(w http.ResponseWriter, proto valueobject.VPNProtocol, deviceID, profile string) {
	w.Header().Set("X-Device-ID", deviceID)
	if proto.Effective() == valueobject.ProtocolWireGuard {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="home.conf"`)
	} else {
		w.Header().Set("Content-Type", "application/x-openvpn-profile")
		w.Header().Set("Content-Disposition", `attachment; filename="client.ovpn"`)
	}
	_, _ = io.WriteString(w, profile)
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

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	if r.Body == nil {
		return true
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	err := decoder.Decode(target)
	if errors.Is(err, io.EOF) {
		return true
	}
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		api.WriteError(w, sharederr.ErrValidation.WithMessage("无效的请求数据"))
		return false
	}
	return true
}
