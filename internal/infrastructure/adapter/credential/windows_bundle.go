package credential

import (
	"github.com/goairix/openvpn/deploy/windows"
	credmodel "github.com/goairix/openvpn/internal/domain/credential/model"
	credport "github.com/goairix/openvpn/internal/domain/credential/port"
)

// WindowsBundleAdapter adapts deploy/windows.Bundle to domain/credential/port.WindowsBundleBuilder.
type WindowsBundleAdapter struct{}

var _ credport.WindowsBundleBuilder = (*WindowsBundleAdapter)(nil)

// NewWindowsBundleAdapter constructs a WindowsBundleAdapter.
func NewWindowsBundleAdapter() *WindowsBundleAdapter {
	return &WindowsBundleAdapter{}
}

// Build creates a Windows WireGuard deployment ZIP bundle.
func (a *WindowsBundleAdapter) Build(profile string, cfg credmodel.WindowsBundleConfig) ([]byte, error) {
	return windows.Bundle(profile, windows.Config{
		SiteID:        cfg.SiteID,
		DeploymentID:  cfg.DeploymentID,
		AccessMode:    cfg.AccessMode,
		LanAddress:    cfg.LanAddress,
		TunnelAddress: cfg.TunnelAddress,
		PublicKey:     cfg.PublicKey,
	})
}
