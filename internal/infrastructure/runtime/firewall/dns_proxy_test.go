package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPolicyBatchDNSProxyRulesOnlyWhenEnabled(t *testing.T) {
	ifaces := Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}
	snap := Snapshot{
		Version: 15,
		DNSProxy: &domain.DNSProxyPolicy{
			Enabled:              true,
			ListenPort:           53,
			Upstreams:            []string{"10.0.0.53:53"},
			PrivateDomains:       []string{"corp.internal"},
			EnforceAuthorization: true,
			TunnelGateways: []netip.Addr{
				netip.MustParseAddr("10.8.0.1"),
				netip.MustParseAddr("fd00:8::1"),
			},
		},
	}

	batch, _, err := PolicyBatch(ifaces, snap, true)
	if err != nil {
		t.Fatalf("PolicyBatch with DNSProxy failed: %v", err)
	}
	for _, want := range []string{
		`iifname "tun-vpn" ip daddr 10.8.0.1 udp dport 53 accept`,
		`iifname "tun-vpn" ip daddr 10.8.0.1 tcp dport 53 accept`,
		`iifname "tun-vpn" ip6 daddr fd00:8::1 udp dport 53 accept`,
		`oifname "tun-vpn" ct state established,related ip saddr 10.8.0.1 udp sport 53 accept`,
		`oifname "tun-vpn" ct state established,related ip6 saddr fd00:8::1 tcp sport 53 accept`,
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("missing expected DNS proxy nftables rule %q in:\n%s", want, batch)
		}
	}

	// Disabled DNSProxy must NOT emit any port 53 input/output rules.
	snapOff := Snapshot{Version: 15, DNSProxy: &domain.DNSProxyPolicy{Enabled: false}}
	batchOff, _, err := PolicyBatch(ifaces, snapOff, true)
	if err != nil {
		t.Fatalf("PolicyBatch with disabled DNSProxy failed: %v", err)
	}
	if strings.Contains(batchOff, "dport 53") || strings.Contains(batchOff, "sport 53") {
		t.Fatalf("disabled DNSProxy should not emit port 53 rules:\n%s", batchOff)
	}
}
