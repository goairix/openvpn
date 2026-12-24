package repository

import (
	"context"

	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	idmodel "github.com/goairix/openvpn/internal/domain/identity/model"
)

// PortalViewRepository builds module-scoped management snapshots, personal VPN views, and user detail views.
type PortalViewRepository interface {
	ManagementData(ctx context.Context, actor idmodel.User) (map[string]any, error)
	MyVPNView(ctx context.Context, user idmodel.User, devices []credmodel.DeviceView) (map[string]any, error)
	UserDetailView(ctx context.Context, actor idmodel.User, targetUserID string, devices []credmodel.DeviceView) (map[string]any, bool, error)
}
