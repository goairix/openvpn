// Package model defines domain models for user and site VPN credentials.
package model

import (
	"net/netip"

	"github.com/goairix/openvpn/internal/domain/shared/valueobject"
)

// SiteCredentialSpec holds the site fields needed to validate and build a site profile or Windows bundle.
type SiteCredentialSpec struct {
	ID            string
	DeploymentID  string
	Protocol      valueobject.VPNProtocol
	AccessMode    valueobject.SiteAccessMode
	Prefixes      []netip.Prefix
	Enabled       bool
	Deleted       bool
	TunnelAddress netip.Addr
	MappingPort   uint16
	HasWireGuard  bool
}

// SiteDeviceBinding describes an active published device binding belonging to a site.
type SiteDeviceBinding struct {
	DeviceID      string
	TunnelAddress string
	PublicKey     string
	Active        bool
}

// WindowsBundleConfig carries the parameters passed to the Windows WireGuard bundle builder.
type WindowsBundleConfig struct {
	SiteID        string
	DeploymentID  string
	AccessMode    string
	LanAddress    string
	TunnelAddress string
	PublicKey     string
}

// SiteProfilePayload is the downloadable site profile or Windows ZIP bundle.
type SiteProfilePayload struct {
	Filename    string
	ContentType string
	Data        []byte
}
