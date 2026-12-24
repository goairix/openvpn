package firewall

import (
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestLegacySnapshotDigest(t *testing.T) {
	s := Snapshot{Version: 7, Devices: []DevicePolicy{{Protocol: domain.ProtocolOpenVPN, TunnelIP: netip.MustParseAddr("10.8.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("10.30.0.0/24")}}}}
	got, err := SnapshotDigest(s)
	if err != nil {
		t.Fatal(err)
	}
	const want = "18f2ea2dd6a322ca57080513086b0ebbaa0b8ed0e536d731b3b5afe038d92123"
	if got != want {
		t.Fatalf("legacy digest changed: %s", got)
	}
	s.Devices[0].Protocol = "bogus"
	if _, err = SnapshotDigest(s); err == nil {
		t.Fatal("unknown protocol accepted")
	}
}
func TestDualProtocolPolicy(t *testing.T) {
	s := Snapshot{Version: 1, Devices: []DevicePolicy{{TunnelIP: netip.MustParseAddr("10.8.0.2"), Destinations: []netip.Prefix{netip.MustParsePrefix("192.168.10.20/32")}}}, Sites: []domain.SitePolicy{{ID: "site-home", DeviceID: "dev-home", Protocol: domain.ProtocolWireGuard, TunnelIP: netip.MustParseAddr("10.90.0.2"), Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}, WireGuard: &domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}, Peers: []domain.WireGuardPeer{{DeviceID: "dev-home", PublicKey: "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=", TunnelIP: netip.MustParseAddr("10.90.0.2"), SitePrefixes: []netip.Prefix{netip.MustParsePrefix("192.168.10.0/24")}}}}}
	batch, _, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}, s, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`iifname "tun-vpn" oifname "wg-vpn"`, `iifname "wg-vpn" oifname "tun-vpn"`, `ct direction reply`, `iifname "wg-vpn" drop`, `ip daddr @site_networks drop`} {
		if !strings.Contains(batch, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(batch, "masquerade") {
		t.Fatal("unexpected NAT")
	}
	s.WireGuard.Peers[0].TunnelIP = netip.MustParseAddr("10.90.0.3")
	if _, err = SnapshotDigest(s); err == nil {
		t.Fatal("peer mismatch accepted")
	}
}

func TestTunnelNodeBindingValidation(t *testing.T) {
	ip := netip.MustParseAddr("10.90.0.2")
	target := netip.PrefixFrom(ip, 32)
	s := Snapshot{Version: 1, Devices: []DevicePolicy{{TunnelIP: netip.MustParseAddr("10.8.0.2"), Destinations: []netip.Prefix{target}}}, Sites: []domain.SitePolicy{{ID: "node-test", DeviceID: "dev-node", Protocol: domain.ProtocolWireGuard, AccessMode: domain.SiteAccessTunnel, TunnelIP: ip}}, WireGuard: &domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}, Peers: []domain.WireGuardPeer{{DeviceID: "dev-node", PublicKey: "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=", TunnelIP: ip}}}}
	batch, _, err := PolicyBatch(Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn"}, s, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(batch, "elements = { 10.90.0.2/32 }") {
		t.Fatal("node missing target")
	}
	s.Sites = nil
	if _, err = SnapshotDigest(s); err == nil {
		t.Fatal("unbound node accepted")
	}
}
