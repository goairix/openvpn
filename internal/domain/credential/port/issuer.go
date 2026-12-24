// Package port defines outbound infrastructure ports for issuing, revoking, and inspecting VPN credentials.
package port

import (
	"context"
	"time"

	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
)

// CredentialBackend encapsulates gateway-backed OpenVPN/WireGuard credential issuance, revocation,
// and site address release behind a pure domain port.
type CredentialBackend interface {
	DownloadOpenVPNDevice(ctx context.Context, userID, deviceID, name string) (credmodel.Delivery, error)
	DownloadWireGuardDevice(ctx context.Context, userID, deviceID, name string, includeDNS bool) (credmodel.Delivery, error)
	DownloadSiteProfile(ctx context.Context, actorID, siteID string) (credmodel.Delivery, error)
	Revoke(ctx context.Context, deviceID, actorID string) error
	ReleaseDeletedSiteAddress(ctx context.Context, actorID, siteID string) error
}

// DeviceReadRepository reads device ownership, views, site specs, and RBAC permission checks for credential operations.
type DeviceReadRepository interface {
	ListUserDeviceViews(ctx context.Context, userID string, includeExpiry bool) (credmodel.UserDevicesSnapshot, error)
	UserOwnsActiveDevice(ctx context.Context, userID, deviceID string) (bool, error)
	ListActiveUserWireGuardDeviceIDs(ctx context.Context, userID string) ([]string, error)
	CanAdminManageUser(ctx context.Context, actorID, targetUserID string) error
	ReadSiteSpec(ctx context.Context, siteID string) (credmodel.SiteCredentialSpec, bool, error)
	ListActiveSiteDeviceIDs(ctx context.Context, siteID string) ([]string, error)
	FindPublishedSiteDevice(ctx context.Context, siteID, deviceID string) (credmodel.SiteDeviceBinding, bool, error)
	RecordAudit(ctx context.Context, actor, action string) error
}

// WindowsBundleBuilder packages a WireGuard profile and deployment metadata into a Windows ZIP bundle.
type WindowsBundleBuilder interface {
	Build(profile string, cfg credmodel.WindowsBundleConfig) ([]byte, error)
}

// CertExpiryReader queries an OpenVPN client certificate's NotAfter timestamp.
type CertExpiryReader interface {
	DeviceCertExpiry(ctx context.Context, deviceID string) (time.Time, error)
}
