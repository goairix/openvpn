package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPolicyBatchICMPv4AndICMPv6Rules(t *testing.T) {
	ifaces := Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}
	snap := Snapshot{
		Version: 11,
		NAT:     true,
		WireGuard: &domain.WireGuardPolicy{
			Config: domain.WireGuardConfig{
				Enabled:         true,
				Port:            51820,
				PublicHost:      "vpn.example.com",
				TunnelNetwork:   netip.MustParsePrefix("10.88.0.0/24"),
				TunnelNetworkV6: netip.MustParsePrefix("fd00:88::/64"),
				MTU:             1420,
			},
			Peers: []domain.WireGuardPeer{
				{
					DeviceID:   "dev-wg1",
					PublicKey:  "gB6p8K5jX0W8H6r0T7L6d9M0N1P2Q3R4S5T6U7V8W9E=",
					TunnelIP:   netip.MustParseAddr("10.88.0.2"),
					TunnelIPv6: netip.MustParseAddr("fd00:88::2"),
				},
			},
		},
		Devices: []DevicePolicy{
			{
				Protocol:   domain.ProtocolOpenVPN,
				TunnelIP:   netip.MustParseAddr("10.8.0.2"),
				TunnelIPv6: netip.MustParseAddr("fd00:8::2"),
				ICMPDestinations: []netip.Prefix{
					netip.MustParsePrefix("10.20.0.10/32"),
					netip.MustParsePrefix("fd10:20::10/128"),
				},
			},
			{
				Protocol:   domain.ProtocolWireGuard,
				TunnelIP:   netip.MustParseAddr("10.88.0.2"),
				TunnelIPv6: netip.MustParseAddr("fd00:88::2"),
				PortRules: []domain.PortDestination{
					{Prefix: netip.MustParsePrefix("10.20.0.10/32"), Protocol: "tcp", From: 443, To: 443},
				},
				ICMPDestinations: []netip.Prefix{
					netip.MustParsePrefix("10.20.0.10/32"),
					netip.MustParsePrefix("fd10:20::10/128"),
				},
			},
		},
	}

	batch, status, err := PolicyBatch(ifaces, snap, true)
	if err != nil {
		t.Fatalf("PolicyBatch ICMP failed: %v", err)
	}
	if status.Version != 11 || status.Digest == "" {
		t.Fatalf("unexpected status: %+v", status)
	}
	for _, want := range []string{
		"set device_0_icmp { type ipv4_addr; flags interval; auto-merge; elements = { 10.20.0.10/32 }; }",
		"set device_0_icmp_v6 { type ipv6_addr; flags interval; auto-merge; elements = { fd10:20::10/128 }; }",
		`iifname "tun-vpn" ip saddr 10.8.0.2 ip daddr @device_0_icmp ip protocol icmp icmp type echo-request accept`,
		`oifname "tun-vpn" ct direction reply ct state established ip daddr 10.8.0.2 ip saddr @device_0_icmp ip protocol icmp icmp type echo-reply accept`,
		`iifname "tun-vpn" ip6 saddr fd00:8::2 ip6 daddr @device_0_icmp_v6 ip6 nexthdr icmpv6 icmpv6 type echo-request accept`,
		`oifname "tun-vpn" ct direction reply ct state established ip6 daddr fd00:8::2 ip6 saddr @device_0_icmp_v6 ip6 nexthdr icmpv6 icmpv6 type echo-reply accept`,
		`ip saddr 10.8.0.2 ip daddr @device_0_icmp ip protocol icmp masquerade`,
		`ip6 saddr fd00:8::2 ip6 daddr @device_0_icmp_v6 ip6 nexthdr icmpv6 masquerade`,
		`iifname "wg-vpn" ip saddr 10.88.0.2 ip daddr @device_1_icmp ip protocol icmp icmp type echo-request accept`,
		`oifname "wg-vpn" ct direction reply ct state established ip daddr 10.88.0.2 ip saddr @device_1_icmp ip protocol icmp icmp type echo-reply accept`,
		`iifname "wg-vpn" ip6 saddr fd00:88::2 ip6 daddr @device_1_icmp_v6 ip6 nexthdr icmpv6 icmpv6 type echo-request accept`,
		`oifname "wg-vpn" ct direction reply ct state established ip6 daddr fd00:88::2 ip6 saddr @device_1_icmp_v6 ip6 nexthdr icmpv6 icmpv6 type echo-reply accept`,
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("missing expected ICMP nftables rule %q in:\n%s", want, batch)
		}
	}

	// Reject IPv6 ICMP destination when device has no TunnelIPv6.
	bad := Snapshot{
		Version: 12,
		Devices: []DevicePolicy{
			{
				Protocol:         domain.ProtocolOpenVPN,
				TunnelIP:         netip.MustParseAddr("10.8.0.2"),
				ICMPDestinations: []netip.Prefix{netip.MustParsePrefix("fd10:20::10/128")},
			},
		},
	}
	if _, _, err := PolicyBatch(ifaces, bad, false); err == nil {
		t.Fatalf("expected IPv6 ICMP destination without TunnelIPv6 to be rejected")
	}
}
