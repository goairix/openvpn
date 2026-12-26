package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPolicyBatchPBRPrivateGuardAndMeshBackbone(t *testing.T) {
	snap := Snapshot{
		Version: 7,
		Devices: []DevicePolicy{
			{
				Protocol:      domain.ProtocolOpenVPN,
				TunnelIP:      netip.MustParseAddr("10.8.0.2"),
				AllowExitNode: true,
			},
		},
		MeshBackbone: &domain.MeshBackbonePolicy{
			Enabled:    true,
			ListenPort: 51821,
			LocalIP:    netip.MustParseAddr("100.127.0.1"),
		},
		PBR: &domain.PBRPolicy{
			Enabled: true,
			Exits: []domain.PBRExitTarget{
				{
					ID:            "exit-sg",
					FWMark:        0x103,
					RouteTableID:  103,
					StaticCIDRsV4: []netip.Prefix{netip.MustParsePrefix("1.1.1.0/24")},
					DomainSuffix:  []string{"openai.com"},
				},
				{
					ID:     "__block__",
					FWMark: 0x1ff,
					Block:  true,
				},
			},
		},
	}

	batch, _, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}, snap, false)
	if err != nil {
		t.Fatalf("PolicyBatch: %v", err)
	}

	// Verify dynamic timeout sets are generated cleanly.
	for _, want := range []string{
		"set pbr_v4_103 { type ipv4_addr; flags interval, timeout; auto-merge; elements = { 1.1.1.0/24 }; }",
		"set pbr_v4_1ff { type ipv4_addr; flags interval, timeout; auto-merge; }",
		"chain vpn_pbr_prerouting { type filter hook prerouting priority mangle; policy accept;",
		"meta mark set 0x103",
		`iifname "tun-vpn" ip daddr @pbr_v4_1ff drop`,
		`iifname "wg-mesh" drop`,
		`iifname "wg-mesh" oifname != "wg-mesh" ip daddr != @exit_private_v4 masquerade`,
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("PolicyBatch missing %q\nfull batch:\n%s", want, batch)
		}
	}

	// Critical invariant: @exit_private_v4 return MUST appear BEFORE any meta mark set inside vpn_pbr_prerouting!
	idxGuard := strings.Index(batch, "ip daddr @exit_private_v4 return")
	idxMark := strings.Index(batch, "meta mark set 0x103")
	if idxGuard < 0 || idxMark < 0 || idxGuard >= idxMark {
		t.Fatalf("expected private guard before mark rule (guard=%d mark=%d)", idxGuard, idxMark)
	}
}
