package gateway

import "net/netip"

// DeviceConfig binds a certificate identity to its sole assigned IPv4.
type DeviceConfig struct {
	ID         string
	CommonName string
	TunnelIP   netip.Addr
	// AccountProfile permits the account owner to download the same profile again.
	AccountProfile bool
}

// AllowsSource checks the certificate identity and learned address against the device binding.
func (d DeviceConfig) AllowsSource(commonName string, source netip.Addr) bool {
	return d.CommonName != "" && d.CommonName == commonName && d.TunnelIP.Is4() && source == d.TunnelIP
}
