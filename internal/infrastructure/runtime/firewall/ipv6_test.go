package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPolicyBatchDualStackIPv6RulesAndNAT66(t *testing.T) {
	ifaces := Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}
	snap := Snapshot{
		Version:       3,
		NAT:           true,
		FlowAuditMode: "all",
		Devices: []DevicePolicy{
			{
				Protocol:   domain.ProtocolOpenVPN,
				TunnelIP:   netip.MustParseAddr("10.8.0.2"),
				TunnelIPv6: netip.MustParseAddr("fd00:8::2"),
				Destinations: []netip.Prefix{
					netip.MustParsePrefix("10.20.0.0/24"),
					netip.MustParsePrefix("fd10:20::/64"),
				},
				PortRules: []domain.PortDestination{
					{Prefix: netip.MustParsePrefix("fd10:30::1/128"), Protocol: "tcp", From: 443, To: 443},
				},
				UplinkKbps:   4096,
				DownlinkKbps: 8192,
			},
		},
	}

	batch, status, err := PolicyBatch(ifaces, snap, true)
	if err != nil {
		t.Fatalf("PolicyBatch dual-stack failed: %v", err)
	}
	if status.Version != 3 || status.Digest == "" {
		t.Fatalf("unexpected status: %+v", status)
	}
	for _, want := range []string{
		"set isolated { type ipv4_addr; }",
		"set isolated_v6 { type ipv6_addr; }",
		"set device_0 { type ipv4_addr; flags interval; auto-merge; elements = { 10.20.0.0/24 }; }",
		"set device_0_v6 { type ipv6_addr; flags interval; auto-merge; elements = { fd10:20::/64 }; }",
		"iifname \"tun-vpn\" ip6 saddr @isolated_v6 drop",
		"oifname \"tun-vpn\" ip6 daddr @isolated_v6 drop",
		"iifname \"tun-vpn\" ip6 saddr fd00:8::2 limit rate over 512 kbytes/second burst 256 kbytes drop",
		"iifname \"tun-vpn\" ip6 saddr fd00:8::2 ip6 daddr @device_0_v6 jump log_allow",
		"oifname \"tun-vpn\" ct direction reply ct state established ip6 daddr fd00:8::2 ip6 saddr @device_0_v6 accept",
		"iifname \"tun-vpn\" ip6 saddr fd00:8::2 ip6 daddr fd10:30::1/128 tcp dport 443 jump log_allow",
		"oifname \"tun-vpn\" ct direction reply ct state established ip6 daddr fd00:8::2 ip6 saddr fd10:30::1/128 tcp sport 443 accept",
		"ip6 saddr fd00:8::2 ip6 daddr @device_0_v6 masquerade",
		"ip6 saddr fd00:8::2 ip6 daddr fd10:30::1/128 tcp dport 443 masquerade",
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("missing expected dual-stack nftables rule %q in:\n%s", want, batch)
		}
	}

	// Reject IPv6 destination when device has no TunnelIPv6.
	bad := snap
	bad.Devices = []DevicePolicy{
		{
			TunnelIP:     netip.MustParseAddr("10.8.0.2"),
			Destinations: []netip.Prefix{netip.MustParsePrefix("fd10:20::/64")},
		},
	}
	if _, _, err := PolicyBatch(ifaces, bad, false); err == nil {
		t.Fatalf("expected IPv6 destination without TunnelIPv6 to be rejected")
	}
}

func TestDeviceConfigDualStackBindingAndAllowsSource(t *testing.T) {
	dc := DeviceConfig{
		ID:              "dev-0123456789abcdef0123456789abcdef",
		CommonName:      "dev-0123456789abcdef0123456789abcdef",
		TunnelIP:        netip.MustParseAddr("10.8.0.2"),
		TunnelIPv6:      netip.MustParseAddr("fd00:8::2"),
		TunnelV6Bits:    64,
		TunnelV6Gateway: netip.MustParseAddr("fd00:8::1"),
	}
	body := dc.Binding("255.255.255.0")
	if !strings.Contains(body, "ifconfig-ipv6-push fd00:8::2/64 fd00:8::1\n") {
		t.Fatalf("missing ifconfig-ipv6-push in CCD:\n%s", body)
	}
	assigned, prefixes, err := ParseBinding(body)
	if err != nil || assigned != dc.TunnelIP || len(prefixes) != 0 {
		t.Fatalf("ParseBinding failed on dual-stack CCD: ip=%v prefixes=%v err=%v", assigned, prefixes, err)
	}
	if !dc.AllowsSource(dc.CommonName, dc.TunnelIP) || !dc.AllowsSource(dc.CommonName, dc.TunnelIPv6) {
		t.Fatalf("AllowsSource should accept both assigned IPv4 and IPv6")
	}
	if dc.AllowsSource(dc.CommonName, netip.MustParseAddr("fd00:8::9")) {
		t.Fatalf("AllowsSource must reject foreign IPv6")
	}
}
