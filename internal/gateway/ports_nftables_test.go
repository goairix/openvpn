package gateway

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/goairix/openvpn/internal/domain"
)

func TestPolicyBatchL4PortRulesAndDigest(t *testing.T) {
	ifaces := Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}
	snap := Snapshot{
		Version: 3,
		NAT:     true,
		Devices: []DevicePolicy{{
			TunnelIP: netip.MustParseAddr("10.9.0.2"),
			PortRules: []domain.PortDestination{
				{Prefix: netip.MustParsePrefix("10.0.0.13/32"), Protocol: "tcp", From: 5432, To: 5432},
				{Prefix: netip.MustParsePrefix("10.0.0.0/24"), Protocol: "udp", From: 53, To: 53},
				{Prefix: netip.MustParsePrefix("10.0.0.20/32"), Protocol: "tcp", From: 8000, To: 8080},
			},
		}},
	}
	batch, status1, err := PolicyBatch(ifaces, snap, false)
	if err != nil {
		t.Fatalf("PolicyBatch: %v", err)
	}
	for _, want := range []string{
		`iifname "tun-vpn" ip saddr 10.9.0.2 ip daddr 10.0.0.13/32 tcp dport 5432 accept`,
		`oifname "tun-vpn" ct direction reply ct state established ip daddr 10.9.0.2 ip saddr 10.0.0.13/32 tcp sport 5432 accept`,
		`iifname "tun-vpn" ip saddr 10.9.0.2 ip daddr 10.0.0.0/24 udp dport 53 accept`,
		`iifname "tun-vpn" ip saddr 10.9.0.2 ip daddr 10.0.0.20/32 tcp dport 8000-8080 accept`,
		`ip saddr 10.9.0.2 ip daddr 10.0.0.13/32 tcp dport 5432 masquerade`,
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("missing expected nft rule %q in:\n%s", want, batch)
		}
	}
	if strings.Contains(batch, "set device_0") {
		t.Fatalf("L4-only device must not create unrestricted L3 set:\n%s", batch)
	}

	// Changing a port must change the canonical digest.
	snap.Devices[0].PortRules[0].From, snap.Devices[0].PortRules[0].To = 5433, 5433
	_, status2, err := PolicyBatch(ifaces, snap, false)
	if err != nil {
		t.Fatal(err)
	}
	if status1.Digest == status2.Digest {
		t.Fatal("digest did not change when L4 port changed")
	}
}
