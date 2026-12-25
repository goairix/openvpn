package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPolicyBatchZTNATargetsLeastPrivilege(t *testing.T) {
	ifaces := Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}
	snap := Snapshot{
		Version: 31,
		ZTNATargets: []domain.ZTNATargetPolicy{
			{Prefix: netip.MustParsePrefix("192.168.10.3/32"), Port: 8006},
			{Prefix: netip.MustParsePrefix("192.168.10.3/32"), Port: 8006}, // duplicate must deduplicate
			{Prefix: netip.MustParsePrefix("fd00:10::5/128"), Port: 443},
		},
	}

	batch, _, err := PolicyBatch(ifaces, snap, true)
	if err != nil {
		t.Fatalf("PolicyBatch with ZTNATargets failed: %v", err)
	}
	for _, want := range []string{
		`oifname "wg-vpn" ip daddr 192.168.10.3/32 tcp dport 8006 accept`,
		`iifname "wg-vpn" ct direction reply ct state established ip saddr 192.168.10.3/32 tcp sport 8006 accept`,
		`oifname "tun-vpn" ip daddr 192.168.10.3/32 tcp dport 8006 accept`,
		`oifname "wg-vpn" ip6 daddr fd00:10::5/128 tcp dport 443 accept`,
		`iifname "wg-vpn" ct direction reply ct state established ip6 saddr fd00:10::5/128 tcp sport 443 accept`,
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("missing expected ZTNA nftables rule %q in:\n%s", want, batch)
		}
	}
	if strings.Count(batch, `oifname "wg-vpn" ip daddr 192.168.10.3/32 tcp dport 8006 accept`) != 1 {
		t.Fatalf("duplicate ZTNA target was not deduplicated:\n%s", batch)
	}
	// Accept rules must appear before default-drop in both vpn_input and vpn_output.
	inAccept := strings.Index(batch, `iifname "wg-vpn" ct direction reply ct state established ip saddr 192.168.10.3/32 tcp sport 8006 accept`)
	inDrop := strings.Index(batch, `iifname "wg-vpn" drop`)
	if inAccept < 0 || inDrop < 0 || inAccept > inDrop {
		t.Fatalf("vpn_input ZTNA reply rule must precede wg-vpn drop (accept=%d, drop=%d)", inAccept, inDrop)
	}
	outAccept := strings.Index(batch, `oifname "wg-vpn" ip daddr 192.168.10.3/32 tcp dport 8006 accept`)
	outDrop := strings.Index(batch, `oifname "wg-vpn" drop`)
	if outAccept < 0 || outDrop < 0 || outAccept > outDrop {
		t.Fatalf("vpn_output ZTNA egress rule must precede wg-vpn drop (accept=%d, drop=%d)", outAccept, outDrop)
	}
}

func TestCanonicalSnapshotRejectsInvalidZTNATargets(t *testing.T) {
	if _, err := SnapshotDigest(Snapshot{
		Version:     0,
		ZTNATargets: []domain.ZTNATargetPolicy{{Prefix: netip.MustParsePrefix("192.168.10.3/32"), Port: 8006}},
	}); err == nil {
		t.Fatal("expected bootstrap version 0 with ZTNA targets to be rejected")
	}
	for _, tc := range []domain.ZTNATargetPolicy{
		{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Port: 443},
		{Prefix: netip.MustParsePrefix("192.168.10.3/32"), Port: 0},
	} {
		if _, err := SnapshotDigest(Snapshot{Version: 1, ZTNATargets: []domain.ZTNATargetPolicy{tc}}); err == nil {
			t.Fatalf("expected invalid ZTNA target %+v to be rejected", tc)
		}
	}
}
