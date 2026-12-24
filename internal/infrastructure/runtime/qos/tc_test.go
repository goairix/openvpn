package qos

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestBuildTCCommandsMultiInterfaceAndTeardown(t *testing.T) {
	ifaces := map[domain.VPNProtocol]string{
		domain.ProtocolOpenVPN:   "tun-vpn",
		domain.ProtocolWireGuard: "wg0",
	}

	// Empty limits still clear existing qdiscs on both interfaces.
	teardown := BuildTCCommands(ifaces, nil)
	if len(teardown) != 2 {
		t.Fatalf("expected 2 teardown commands, got %d: %+v", len(teardown), teardown)
	}
	for _, c := range teardown {
		if !c.IgnoreError || strings.Join(c.Args[:2], " ") != "qdisc del" {
			t.Fatalf("unexpected teardown cmd: %+v", c)
		}
	}

	cmds := BuildTCCommands(ifaces, []DeviceRate{
		{Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.5"), DownlinkKbps: 2048},
		{Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), DownlinkKbps: 5120},
		{Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.9.0.3"), DownlinkKbps: 10240},
		{Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.9"), DownlinkKbps: 0}, // unlimited -> skipped
	})

	joined := make([]string, len(cmds))
	for i, c := range cmds {
		joined[i] = strings.Join(c.Args, " ")
	}
	all := strings.Join(joined, "\n")
	for _, want := range []string{
		"qdisc add dev tun-vpn root handle 1: htb default 9999",
		"class add dev tun-vpn parent 1: classid 1:9999 htb rate 10000mbit ceil 10000mbit",
		"class add dev tun-vpn parent 1: classid 1:10 htb rate 5120kbit ceil 5120kbit",
		"filter add dev tun-vpn protocol ip parent 1: prio 1 u32 match ip dst 10.8.0.2/32 flowid 1:10",
		"class add dev tun-vpn parent 1: classid 1:11 htb rate 2048kbit ceil 2048kbit",
		"filter add dev tun-vpn protocol ip parent 1: prio 1 u32 match ip dst 10.8.0.5/32 flowid 1:11",
		"qdisc add dev wg0 root handle 1: htb default 9999",
		"filter add dev wg0 protocol ip parent 1: prio 1 u32 match ip dst 10.9.0.3/32 flowid 1:10",
	} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing expected tc command %q in:\n%s", want, all)
		}
	}
	if strings.Contains(all, "10.8.0.9") {
		t.Fatalf("unlimited device 10.8.0.9 must not receive a throttled class")
	}

	// Dual-stack device shares the same HTB class via a protocol ipv6 u32 filter.
	dualCmds := BuildTCCommands(map[domain.VPNProtocol]string{domain.ProtocolOpenVPN: "tun-vpn"}, []DeviceRate{
		{
			Protocol:     domain.ProtocolOpenVPN,
			TunnelIP:     netip.MustParseAddr("10.8.0.2"),
			TunnelIPv6:   netip.MustParseAddr("fd00:8::2"),
			DownlinkKbps: 5120,
		},
	})
	dualJoined := make([]string, len(dualCmds))
	for i, c := range dualCmds {
		dualJoined[i] = strings.Join(c.Args, " ")
	}
	dualAll := strings.Join(dualJoined, "\n")
	if !strings.Contains(dualAll, "filter add dev tun-vpn protocol ipv6 parent 1: prio 2 u32 match ip6 dst fd00:8::2/128 flowid 1:10") {
		t.Fatalf("expected IPv6 u32 filter sharing class 1:10:\n%s", dualAll)
	}
}
