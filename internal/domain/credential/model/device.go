// Package model defines domain models for user and site VPN credentials.
package model

import (
	"net/netip"
	"strings"
	"time"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// Device is a credential binding and fixed tunnel IP assigned to a VPN user or dedicated site.
type Device struct {
	ID             string
	Name           string
	Protocol       valueobject.VPNProtocol
	PublicKey      string
	ExportedRoutes []netip.Prefix
	SiteID         string
	UserID         string
	TunnelIP       netip.Addr
	Enabled        bool
	AccountProfile bool
	Pending        bool
	DeliveryUntil  time.Time
	Revoked        bool
	CreatedAt      time.Time
}

// DisplayName returns the device name or the localized default label.
func (d Device) DisplayName() string {
	if trimmed := strings.TrimSpace(d.Name); trimmed != "" {
		return trimmed
	}
	return "默认设备"
}

// StatusLabel returns the human-readable lifecycle status of d.
func (d Device) StatusLabel() string {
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

// Delivery holds a newly generated or re-downloaded private VPN configuration profile.
type Delivery struct {
	Protocol valueobject.VPNProtocol
	DeviceID string
	Profile  string
}

// DeviceView is the sanitized API view of one user VPN device.
type DeviceView struct {
	ID               string                  `json:"ID"`
	Name             string                  `json:"Name"`
	Protocol         valueobject.VPNProtocol `json:"Protocol"`
	TunnelIP         string                  `json:"TunnelIP"`
	Status           string                  `json:"Status"`
	CreatedAt        string                  `json:"CreatedAt,omitempty"`
	CertExpiresAt    string                  `json:"CertExpiresAt,omitempty"`
	ExpiringSoon     bool                    `json:"ExpiringSoon,omitempty"`
	RoutesNeedUpdate bool                    `json:"RoutesNeedUpdate,omitempty"`
}

// UserDevicesSnapshot holds a user's active devices and the platform per-protocol cap.
type UserDevicesSnapshot struct {
	Devices               []DeviceView `json:"Devices"`
	MaxDevicesPerProtocol int          `json:"MaxDevicesPerProtocol"`
}
