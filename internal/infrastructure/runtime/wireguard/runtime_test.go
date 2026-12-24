package wireguard

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
)

func TestWireGuardRuntimeValidation(t *testing.T) {
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	desired := &domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}, Peers: []domain.WireGuardPeer{{DeviceID: "bad\nPostUp", PublicKey: "bad", TunnelIP: netip.MustParseAddr("10.90.0.2")}}}
	if err = r.Apply(context.Background(), desired); err == nil {
		t.Fatal("unvalidated kernel request")
	}
}

func TestWireGuardVerifyAddress(t *testing.T) {
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, public, err := r.key("server", true)
	if err != nil {
		t.Fatal(err)
	}
	desired := &domain.WireGuardPolicy{Config: domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}}
	r.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name + " " + strings.Join(args, " ") {
		case "ip -j -d link show":
			return []byte(`[{"ifname":"wg-vpn","ifalias":"openvpn-management-wireguard","mtu":1420,"flags":["UP"],"linkinfo":{"info_kind":"wireguard"}}]`), nil
		case "wg show wg-vpn public-key":
			return []byte(public), nil
		case "wg show wg-vpn listen-port":
			return []byte("51820"), nil
		case "wg show wg-vpn allowed-ips":
			return nil, nil
		case "ip -N -j -4 route show table main":
			return []byte(`[{"dst":"10.90.0.0/24","dev":"wg-vpn","protocol":186}]`), nil
		case "ip -j -4 address show dev wg-vpn":
			return []byte(`[{"ifname":"wg-vpn","addr_info":[]}]`), nil
		default:
			return nil, fmt.Errorf("unexpected command")
		}
	}
	if err = r.Verify(context.Background(), desired); err == nil {
		t.Fatal("missing interface address reported ready")
	}
}

func TestDedicatedNodeRoleValidation(t *testing.T) {
	cfg := domain.WireGuardConfig{Enabled: true, Port: 51820, PublicHost: "vpn.example.com", TunnelNetwork: netip.MustParsePrefix("10.90.0.0/24"), MTU: 1420}
	peer := domain.WireGuardPeer{DeviceID: "dev-abc", SiteID: "site-abc", AccessMode: domain.SiteAccessTunnel, PublicKey: "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=", TunnelIP: netip.MustParseAddr("10.90.0.2")}
	if err := validateDesired(&domain.WireGuardPolicy{Config: cfg, Peers: []domain.WireGuardPeer{peer}}); err != nil {
		t.Fatal(err)
	}
	peer.SiteID = ""
	if err := validateDesired(&domain.WireGuardPolicy{Config: cfg, Peers: []domain.WireGuardPeer{peer}}); err == nil {
		t.Fatal("user cannot claim a node role")
	}
}
