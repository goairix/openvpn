// Package network provides infrastructure adapters for OpenVPN configuration normalization.
package network

import (
	"slices"

	netapp "github.com/goairix/openvpn/internal/application/network/service"
	netmodel "github.com/goairix/openvpn/internal/domain/network/model"
	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/instance"
)

type openVPNNormalizer struct{}

var _ netapp.OpenVPNConfigNormalizer = (*openVPNNormalizer)(nil)

// NewOpenVPNConfigNormalizer adapts internal/instance normalization and Split DNS validation.
func NewOpenVPNConfigNormalizer() netapp.OpenVPNConfigNormalizer {
	return openVPNNormalizer{}
}

func (openVPNNormalizer) NormalizeAndValidate(cfg netmodel.OpenVPNConfig) (netmodel.OpenVPNConfig, error) {
	next, err := instance.Normalize(ToDomainOpenVPNConfig(cfg))
	if err != nil {
		return netmodel.OpenVPNConfig{}, err
	}
	if err := instance.ValidateSplitDNS(next); err != nil {
		return netmodel.OpenVPNConfig{}, err
	}
	return FromDomainOpenVPNConfig(next), nil
}

// ToDomainOpenVPNConfig converts a network domain OpenVPNConfig to legacy domain.Config.
func ToDomainOpenVPNConfig(c netmodel.OpenVPNConfig) domain.Config {
	var extras []domain.RemoteEndpoint
	if len(c.ExtraRemotes) > 0 {
		extras = make([]domain.RemoteEndpoint, len(c.ExtraRemotes))
		for i, r := range c.ExtraRemotes {
			extras[i] = domain.RemoteEndpoint{Host: r.Host, Port: r.Port, Protocol: r.Protocol}
		}
	}
	return domain.Config{
		ListenIP:          c.ListenIP,
		Port:              c.Port,
		TunnelNetwork:     c.TunnelNetwork,
		TunnelNetworkV6:   c.TunnelNetworkV6,
		Routes:            slices.Clone(c.Routes),
		DNS:               slices.Clone(c.DNS),
		Protocol:          c.Protocol,
		PublicHost:        c.PublicHost,
		Forwarding:        c.Forwarding,
		DNSSearch:         slices.Clone(c.DNSSearch),
		TLSMinimum:        c.TLSMinimum,
		DataCiphers:       slices.Clone(c.DataCiphers),
		KeepaliveInterval: c.KeepaliveInterval,
		KeepaliveTimeout:  c.KeepaliveTimeout,
		SessionTimeout:    c.SessionTimeout,
		MaxClients:        c.MaxClients,
		MTU:               c.MTU,
		TLSCryptV2:        c.TLSCryptV2,
		ExtraRemotes:      extras,
	}
}

// FromDomainOpenVPNConfig converts legacy domain.Config to network domain OpenVPNConfig.
func FromDomainOpenVPNConfig(c domain.Config) netmodel.OpenVPNConfig {
	var extras []netmodel.RemoteEndpoint
	if len(c.ExtraRemotes) > 0 {
		extras = make([]netmodel.RemoteEndpoint, len(c.ExtraRemotes))
		for i, r := range c.ExtraRemotes {
			extras[i] = netmodel.RemoteEndpoint{Host: r.Host, Port: r.Port, Protocol: r.Protocol}
		}
	}
	return netmodel.OpenVPNConfig{
		ListenIP:          c.ListenIP,
		Port:              c.Port,
		TunnelNetwork:     c.TunnelNetwork,
		TunnelNetworkV6:   c.TunnelNetworkV6,
		Routes:            slices.Clone(c.Routes),
		DNS:               slices.Clone(c.DNS),
		Protocol:          c.Protocol,
		PublicHost:        c.PublicHost,
		Forwarding:        c.Forwarding,
		DNSSearch:         slices.Clone(c.DNSSearch),
		TLSMinimum:        c.TLSMinimum,
		DataCiphers:       slices.Clone(c.DataCiphers),
		KeepaliveInterval: c.KeepaliveInterval,
		KeepaliveTimeout:  c.KeepaliveTimeout,
		SessionTimeout:    c.SessionTimeout,
		MaxClients:        c.MaxClients,
		MTU:               c.MTU,
		TLSCryptV2:        c.TLSCryptV2,
		ExtraRemotes:      extras,
	}
}
