// Package model defines domain aggregates and value objects for OpenVPN, WireGuard, and Site topology.
package model

import "net/netip"

// RemoteEndpoint defines an additional OpenVPN client fallback endpoint.
type RemoteEndpoint struct {
	Host     string
	Port     uint16
	Protocol string
}

// OpenVPNConfig holds the administrator-editable OpenVPN instance settings.
type OpenVPNConfig struct {
	ListenIP          netip.Addr
	Port              uint16
	TunnelNetwork     netip.Prefix
	TunnelNetworkV6   netip.Prefix `json:",omitempty"`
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
	TLSCryptV2        bool             `json:",omitempty"`
	ExtraRemotes      []RemoteEndpoint `json:",omitempty"`
}

// EffectiveProtocol returns "udp" when Protocol is unset.
func (c OpenVPNConfig) EffectiveProtocol() string {
	if c.Protocol == "" {
		return "udp"
	}
	return c.Protocol
}
