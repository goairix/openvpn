package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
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

func TestWireGuardPeerWithL4RulesAndTunnelPoolGuard(t *testing.T) {
	ifaces := Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}
	wgPool := netip.MustParsePrefix("10.68.0.0/24")
	validKey := "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	target := netip.MustParsePrefix("10.0.0.13/32")

	// WireGuard user with L4-only resource must normalize cleanly and preserve peer routing.
	snap := Snapshot{
		Version: 4,
		WireGuard: &domain.WireGuardPolicy{
			Config: domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: wgPool, MTU: 1420},
			Peers: []domain.WireGuardPeer{{
				DeviceID:     "dev-wg1",
				PublicKey:    validKey,
				TunnelIP:     netip.MustParseAddr("10.68.0.2"),
				Destinations: []netip.Prefix{target},
			}},
		},
		Devices: []DevicePolicy{{
			Protocol:  domain.ProtocolWireGuard,
			TunnelIP:  netip.MustParseAddr("10.68.0.2"),
			PortRules: []domain.PortDestination{{Prefix: target, Protocol: "tcp", From: 5432, To: 5432}},
		}},
	}
	batch, _, err := PolicyBatch(ifaces, snap, false)
	if err != nil {
		t.Fatalf("WireGuard L4-only policy rejected: %v", err)
	}
	if !strings.Contains(batch, `iifname "wg-vpn" ip saddr 10.68.0.2 ip daddr 10.0.0.13/32 tcp dport 5432 accept`) {
		t.Fatalf("missing WireGuard L4 accept rule:\n%s", batch)
	}

	// L4 PortRules targeting another personal WireGuard tunnel IP must be rejected.
	badTarget := netip.MustParsePrefix("10.68.0.3/32")
	snap.WireGuard.Peers[0].Destinations = []netip.Prefix{badTarget}
	snap.Devices[0].PortRules = []domain.PortDestination{{Prefix: badTarget, Protocol: "tcp", From: 22, To: 22}}
	if _, _, err := PolicyBatch(ifaces, snap, false); err == nil {
		t.Fatal("expected rejection when WireGuard L4 PortRules target non-node tunnel IP")
	}
}
