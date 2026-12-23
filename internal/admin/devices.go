package admin

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/credential"
	"github.com/goairix/openvpn/internal/domain"
)

type deviceView struct {
	ID               string             `json:"ID"`
	Name             string             `json:"Name"`
	Protocol         domain.VPNProtocol `json:"Protocol"`
	TunnelIP         string             `json:"TunnelIP"`
	Status           string             `json:"Status"`
	CreatedAt        string             `json:"CreatedAt,omitempty"`
	CertExpiresAt    string             `json:"CertExpiresAt,omitempty"`
	ExpiringSoon     bool               `json:"ExpiringSoon,omitempty"`
	RoutesNeedUpdate bool               `json:"RoutesNeedUpdate,omitempty"`
}

func deviceDisplayName(d domain.Device) string {
	if strings.TrimSpace(d.Name) != "" {
		return strings.TrimSpace(d.Name)
	}
	return "默认设备"
}

func deviceStatusLabel(d domain.Device) string {
	switch {
	case d.Revoked:
		return "已吊销"
	case d.Pending:
		return "待发布"
	case !d.Enabled:
		return "待吊销"
	default:
		return "有效"
	}
}

// decodeOptional decodes an optional JSON body on legacy download endpoints without rejecting
// unknown fields so callers (and realm-isolation tests) probing forged identity fields still
// have identity derived strictly from the authenticated session.
func decodeOptional(w http.ResponseWriter, r *http.Request, input any) bool {
	if r.Body == nil {
		return true
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	err := decoder.Decode(input)
	if errors.Is(err, io.EOF) {
		return true
	}
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, 400, errors.New("无效的请求数据"))
		return false
	}
	return true
}

func (a *app) listUserDeviceViews(ctx context.Context, state domain.State, userID string, includeExpiry bool) []deviceView {
	out := make([]deviceView, 0)
	for _, d := range state.Devices {
		if d.UserID != userID || d.SiteID != "" || d.Revoked {
			continue
		}
		proto := d.Protocol.Effective()
		item := deviceView{
			ID:       d.ID,
			Name:     deviceDisplayName(d),
			Protocol: proto,
			TunnelIP: d.TunnelIP.String(),
			Status:   deviceStatusLabel(d),
		}
		if !d.CreatedAt.IsZero() {
			item.CreatedAt = d.CreatedAt.UTC().Format(time.RFC3339)
		}
		if proto == domain.ProtocolWireGuard {
			item.RoutesNeedUpdate = credential.WireGuardDeviceRoutesNeedUpdate(state, userID, d.ID)
		} else if includeExpiry && a.options.DeviceCertExpiry != nil && d.Enabled && !d.Pending {
			if expiry, err := a.options.DeviceCertExpiry(ctx, d.ID); err == nil && !expiry.IsZero() {
				item.CertExpiresAt = expiry.UTC().Format(time.RFC3339)
				item.ExpiringSoon = time.Until(expiry) < credential.ClientCertRenewalWindow
			}
		}
		out = append(out, item)
	}
	return out
}

func (a *app) myDevices(w http.ResponseWriter, r *http.Request) {
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	user := principal(r)
	write(w, 200, map[string]any{
		"Devices":               a.listUserDeviceViews(r.Context(), state, user.ID, true),
		"MaxDevicesPerProtocol": state.EffectiveMaxDevicesPerProtocol(),
	})
}

func (a *app) createOrDownloadMyDevice(w http.ResponseWriter, r *http.Request) {
	if a.options.Devices == nil {
		fail(w, 409, errors.New("网关凭证服务未配置"))
		return
	}
	var input struct {
		Protocol   domain.VPNProtocol
		DeviceID   string
		Name       string
		IncludeDNS bool
	}
	if !decode(w, r, &input) {
		return
	}
	proto := input.Protocol.Effective()
	if !proto.Valid() {
		fail(w, 400, errors.New("未知 VPN 协议"))
		return
	}
	user := principal(r)
	if proto == domain.ProtocolWireGuard {
		delivery, err := a.options.Devices.DownloadWireGuardDevice(r.Context(), user.ID, input.DeviceID, input.Name, input.IncludeDNS)
		if err != nil {
			fail(w, 409, err)
			return
		}
		w.Header().Set("X-Device-ID", delivery.DeviceID)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="home.conf"`)
		_, _ = io.WriteString(w, delivery.Profile)
		return
	}
	delivery, err := a.options.Devices.DownloadForUserDevice(r.Context(), user.ID, input.DeviceID, input.Name)
	if err != nil {
		fail(w, 409, err)
		return
	}
	if err := a.options.DB.Record(r.Context(), user.ID, "profile.download "+delivery.DeviceID); err != nil {
		fail(w, 500, err)
		return
	}
	w.Header().Set("X-Device-ID", delivery.DeviceID)
	w.Header().Set("Content-Type", "application/x-openvpn-profile")
	w.Header().Set("Content-Disposition", `attachment; filename="client.ovpn"`)
	_, _ = io.WriteString(w, delivery.Profile)
}

func (a *app) revokeMyDevice(w http.ResponseWriter, r *http.Request) {
	if a.options.Devices == nil {
		fail(w, 409, errors.New("网关凭证服务未配置"))
		return
	}
	deviceID := strings.TrimSpace(r.PathValue("id"))
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	user := principal(r)
	owned := false
	for _, d := range state.Devices {
		if d.ID == deviceID && d.UserID == user.ID && d.SiteID == "" && !d.Revoked {
			owned = true
			break
		}
	}
	if !owned {
		fail(w, 404, errors.New("设备不存在或已吊销"))
		return
	}
	if err := a.options.Devices.Revoke(r.Context(), deviceID, user.ID); err != nil {
		fail(w, 409, err)
		return
	}
	write(w, 200, struct{}{})
}

func (a *app) revokeUserDevice(w http.ResponseWriter, r *http.Request) {
	if a.options.Devices == nil {
		fail(w, 409, errors.New("网关凭证服务未配置"))
		return
	}
	targetUserID := r.PathValue("id")
	deviceID := strings.TrimSpace(r.PathValue("deviceId"))
	state, err := a.options.DB.State(r.Context())
	if err != nil {
		fail(w, 500, err)
		return
	}
	actor := principal(r)
	target := state.User(targetUserID)
	if target.ID == "" || target.Deleted {
		fail(w, 404, errors.New("账号不存在"))
		return
	}
	if err := state.CanManageAccount(actor.ID, target); err != nil {
		fail(w, 403, err)
		return
	}
	// Strictly require d.UserID == targetUserID && d.SiteID == "" to prevent IDOR across users or site nodes.
	matched := false
	for _, d := range state.Devices {
		if d.ID == deviceID && d.UserID == targetUserID && d.SiteID == "" && !d.Revoked {
			matched = true
			break
		}
	}
	if !matched {
		fail(w, 404, errors.New("未找到归属该用户的有效设备"))
		return
	}
	if err := a.options.Devices.Revoke(r.Context(), deviceID, actor.ID); err != nil {
		fail(w, 409, err)
		return
	}
	write(w, 200, struct{}{})
}
