package admin

import (
	"context"
	"net/http"
	"strings"

	"github.com/goairix/openvpn/internal/domain"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
)

type deviceView = credmodel.DeviceView

func deviceDisplayName(d domain.Device) string {
	if strings.TrimSpace(d.Name) != "" {
		return strings.TrimSpace(d.Name)
	}
	return "默认设备"
}

func (a *app) listUserDeviceViews(ctx context.Context, _ domain.State, userID string, includeExpiry bool) []deviceView {
	snap, err := a.deviceService.ListUserDevices(ctx, userID, includeExpiry)
	if err != nil {
		return []deviceView{}
	}
	return snap.Devices
}

func (a *app) myDevices(w http.ResponseWriter, r *http.Request) {
	a.deviceHandler.ListMyDevices(w, r, principal(r).ID)
}

func (a *app) createOrDownloadMyDevice(w http.ResponseWriter, r *http.Request) {
	a.deviceHandler.CreateOrDownloadMyDevice(w, r, principal(r).ID)
}

func (a *app) revokeMyDevice(w http.ResponseWriter, r *http.Request) {
	a.deviceHandler.RevokeMyDevice(w, r, principal(r).ID, r.PathValue("id"))
}

func (a *app) revokeUserDevice(w http.ResponseWriter, r *http.Request) {
	a.deviceHandler.RevokeUserDevice(w, r, principal(r).ID, r.PathValue("id"), r.PathValue("deviceId"))
}
