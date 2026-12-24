package gateway

import (
	"net/netip"
	"reflect"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestSnapshotRoundTripPreservesIPv6QoSAndFlowAudit(t *testing.T) {
	orig := domain.Snapshot{
		Version:       7,
		NAT:           true,
		FlowAuditMode: "all",
		DNSProxy: &domain.DNSProxyPolicy{
			Enabled:              true,
			ListenPort:           53,
			Upstreams:            []string{"10.0.0.53:53"},
			PrivateDomains:       []string{"corp.internal"},
			EnforceAuthorization: true,
			TunnelGateways:       []netip.Addr{netip.MustParseAddr("10.8.0.1"), netip.MustParseAddr("10.88.0.1")},
		},
		WireGuard: &domain.WireGuardPolicy{
			Config: domain.WireGuardConfig{
				MappingPorts:    &domain.UDPPortRange{Start: 52000, End: 52199},
				Enabled:         true,
				Port:            51820,
				PublicHost:      "vpn.example.com",
				TunnelNetwork:   netip.MustParsePrefix("10.88.0.0/24"),
				TunnelNetworkV6: netip.MustParsePrefix("fd00:10:88::/64"),
				MTU:             1420,
				EnablePSK:       true,
				PSKGeneration:   3,
				SplitDNS:        []netip.Addr{netip.MustParseAddr("10.10.0.53")},
				SplitDNSDomains: []string{"corp.internal"},
			},
			Peers: []domain.WireGuardPeer{
				{
					DeviceID:     "dev-1",
					PublicKey:    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
					TunnelIP:     netip.MustParseAddr("10.88.0.2"),
					TunnelIPv6:   netip.MustParseAddr("fd00:10:88::2"),
					Destinations: []netip.Prefix{netip.MustParsePrefix("10.200.1.10/32"), netip.MustParsePrefix("fd00:200::10/128")},
				},
			},
		},
		Devices: []domain.DevicePolicy{
			{
				Protocol:     domain.ProtocolWireGuard,
				TunnelIP:     netip.MustParseAddr("10.88.0.2"),
				TunnelIPv6:   netip.MustParseAddr("fd00:10:88::2"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.200.1.10/32"), netip.MustParsePrefix("fd00:200::10/128")},
				PortRules: []domain.PortDestination{
					{Prefix: netip.MustParsePrefix("fd00:200::10/128"), Protocol: "tcp", From: 443, To: 443},
				},
				ICMPDestinations: []netip.Prefix{netip.MustParsePrefix("10.200.1.10/32"), netip.MustParsePrefix("fd00:200::10/128")},
				AllowedDomains:   []string{"app.corp.internal"},
				DownlinkKbps:     50000,
				UplinkKbps:       25000,
			},
		},
	}

	mid := FromDomainSnapshot(orig)
	got := ToDomainSnapshot(mid)
	if !reflect.DeepEqual(orig, got) {
		t.Fatalf("snapshot round-trip lost fields:\norig=%+v\ngot =%+v", orig, got)
	}
}
