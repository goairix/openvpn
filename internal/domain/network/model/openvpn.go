// Package model defines domain aggregates and value objects for OpenVPN, WireGuard, and Site topology.
package model

import "net/netip"

// OpenVPNConfig holds the administrator-editable OpenVPN instance settings.
type OpenVPNConfig struct {
	ListenIP          netip.Addr
	Port              uint16
	TunnelNetwork     netip.Prefix
	Routes            []netip.Prefix
	DNS               []netip.Addr
	Protocol          string
	PublicHost        string
	Forwarding        string
	DNSSearch         []string
	TLSMinimum        string
	DataCiphers       []string
	KeepaliveInterval int
	KeepaliveTimeout  int
	SessionTimeout    int
	MaxClients        int
	MTU               int
}

// EffectiveProtocol returns "udp" when Protocol is unset.
func (c OpenVPNConfig) EffectiveProtocol() string {
	if c.Protocol == "" {
		return "udp"
	}
	return c.Protocol
}
