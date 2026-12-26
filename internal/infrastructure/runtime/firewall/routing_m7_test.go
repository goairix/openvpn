package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPolicyBatchExitNodeAndSiteToSiteRules(t *testing.T) {
	ifaces := Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}
	snap := Snapshot{
		Version: 21,
		Sites: []domain.SitePolicy{
			{
				ID:       "site-a",
				DeviceID: "dev-site-a",
				TunnelIP: netip.MustParseAddr("10.8.0.10"),
				Prefixes: []netip.Prefix{netip.MustParsePrefix("10.100.0.0/24")},
			},
			{
				ID:       "site-b",
				DeviceID: "dev-site-b",
				TunnelIP: netip.MustParseAddr("10.8.0.11"),
				Prefixes: []netip.Prefix{netip.MustParsePrefix("10.200.0.0/24")},
			},
		},
		SiteRoutes: []domain.SiteRoutePolicy{
			{
				ID:            "s2s-1",
				SourceSiteID:  "site-a",
				DestSiteID:    "site-b",
				Ports:         []domain.PortRule{{Protocol: "tcp", From: 5432, To: 5432}},
				Bidirectional: true,
			},
		},
		Devices: []DevicePolicy{
			{
				Protocol:        domain.ProtocolOpenVPN,
				TunnelIP:        netip.MustParseAddr("10.8.0.2"),
				TunnelIPv6:      netip.MustParseAddr("fd00:8::2"),
				AllowExitNode:   true,
				AllowExitNodeV6: true,
			},
		},
	}

	batch, _, err := PolicyBatch(ifaces, snap, true)
	if err != nil {
		t.Fatalf("PolicyBatch M7 failed: %v", err)
	}
	for _, want := range []string{
		"set exit_private_v4 { type ipv4_addr; flags interval; auto-merge; elements = { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4 }; }",
		"set exit_private_v6 { type ipv6_addr; flags interval; auto-merge; elements = { ::/128, ::1/128, 64:ff9b::/96, fc00::/7, fe80::/10, ff00::/8 }; }",
		`iifname "tun-vpn" ip saddr 10.8.0.2 ip daddr != @exit_private_v4 accept`,
		`oifname "tun-vpn" ct direction reply ct state established ip daddr 10.8.0.2 ip saddr != @exit_private_v4 accept`,
		`iifname "tun-vpn" ip6 saddr fd00:8::2 ip6 daddr != @exit_private_v6 accept`,
		`ip saddr 10.8.0.2 ip daddr != @exit_private_v4 masquerade`,
		`ip6 saddr fd00:8::2 ip6 daddr != @exit_private_v6 masquerade`,
		`iifname "tun-vpn" oifname "tun-vpn" ct direction original ip saddr @site_0 ip daddr @site_1 tcp dport 5432 accept`,
		`iifname "tun-vpn" oifname "tun-vpn" ct direction reply ct state established ip saddr @site_1 ip daddr @site_0 tcp sport 5432 accept`,
		`iifname "tun-vpn" oifname "tun-vpn" ct direction original ip saddr @site_1 ip daddr @site_0 tcp dport 5432 accept`,
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("missing expected M7 nftables rule %q in:\n%s", want, batch)
		}
	}

	// Reject site route referencing an unknown site.
	bad := snap
	bad.SiteRoutes = []domain.SiteRoutePolicy{{ID: "bad", SourceSiteID: "site-a", DestSiteID: "site-missing"}}
	if _, _, err := PolicyBatch(ifaces, bad, false); err == nil {
		t.Fatalf("expected invalid site-to-site route to fail")
	}
}
