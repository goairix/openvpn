package firewall

import "net/netip"

// DeviceConfig binds a certificate identity to its assigned tunnel IP(s) and optional site prefixes.
type DeviceConfig struct {
	ID              string
	CommonName      string
	TunnelIP        netip.Addr
	TunnelIPv6      netip.Addr `json:",omitzero"`
	TunnelV6Bits    int        `json:",omitempty"`
	TunnelV6Gateway netip.Addr `json:",omitzero"`
	// AccountProfile permits the account owner to download the same profile again.
	AccountProfile bool
	// SitePrefixes is empty for user credentials; only site credentials may originate these networks.
	SitePrefixes []netip.Prefix `json:",omitempty"`
}

// AllowsSource checks the certificate identity and learned address against the device binding.
func (d DeviceConfig) AllowsSource(commonName string, source netip.Addr) bool {
	if d.CommonName == "" || d.CommonName != commonName || !d.TunnelIP.Is4() {
		return false
	}
	if source.Is4() {
		if source == d.TunnelIP {
			return true
		}
		for _, p := range d.SitePrefixes {
			if p.Contains(source) {
				return true
			}
		}
		return false
	}
	if source.Is6() && d.TunnelIPv6.IsValid() {
		return source == d.TunnelIPv6
	}
	return false
}
