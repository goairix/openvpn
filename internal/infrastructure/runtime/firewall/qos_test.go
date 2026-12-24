package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestPolicyBatchRendersUplinkQoSRules(t *testing.T) {
	snap := Snapshot{
		Version: 1,
		Devices: []DevicePolicy{
			{
				Protocol:     domain.ProtocolOpenVPN,
				TunnelIP:     netip.MustParseAddr("10.8.0.2"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")},
				DownlinkKbps: 10240,
				UplinkKbps:   4096, // 512 kbytes/sec, burst 256 kbytes
			},
			{
				Protocol:     domain.ProtocolOpenVPN,
				TunnelIP:     netip.MustParseAddr("10.8.0.9"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")},
				DownlinkKbps: 0,
				UplinkKbps:   0, // unlimited
			},
		},
	}
	batch, _, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}, snap, false)
	if err != nil {
		t.Fatalf("PolicyBatch: %v", err)
	}
	want := `iifname "tun-vpn" ip saddr 10.8.0.2 limit rate over 512 kbytes/second burst 256 kbytes drop`
	if !strings.Contains(batch, want) {
		t.Fatalf("expected uplink nftables limit rule %q in:\n%s", want, batch)
	}
	if strings.Contains(batch, `10.8.0.9 limit rate`) {
		t.Fatalf("unlimited device 10.8.0.9 must not receive uplink limit rule")
	}
}
