package ipsec

import (
	"context"
	"encoding/xml"
	"net/netip"
	"strings"
	"testing"

	domain "github.com/goairix/openvpn/internal/infrastructure/persistence/statedoc"
	"github.com/goairix/openvpn/internal/infrastructure/runtime/firewall"
)

func TestIPsecRuntimeApplyProfilesAndNftablesXFRM(t *testing.T) {
	r, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	var cmds []string
	r.run = func(_ context.Context, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		cmds = append(cmds, cmd)
		if cmd == "ip link show dev xfrm-vpn" {
			return nil, context.DeadlineExceeded // Force link add branch.
		}
		return []byte(""), nil
	}

	snap := domain.Snapshot{
		Version: 30,
		IPsec: &domain.IPsecPolicy{
			Config: domain.IPsecConfig{
				Enabled:         true,
				PublicHost:      "ikev2.example.com",
				ServerID:        "ikev2.example.com",
				IKEPort:         500,
				NATTPort:        4500,
				TunnelNetwork:   netip.MustParsePrefix("10.99.0.0/24"),
				InterfaceName:   "xfrm-vpn",
				XFRMInterfaceID: 42,
				MTU:             1400,
				DNS:             []netip.Addr{netip.MustParseAddr("10.0.0.53")},
				DNSDomains:      []string{"corp.internal"},
			},
		},
		Devices: []domain.DevicePolicy{
			{
				Protocol:     domain.ProtocolIPsec,
				TunnelIP:     netip.MustParseAddr("10.99.0.2"),
				Destinations: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")},
			},
		},
	}

	if err := r.ApplySnapshot(context.Background(), snap); err != nil {
		t.Fatalf("ApplySnapshot: %v", err)
	}
	joined := strings.Join(cmds, "\n")
	for _, want := range []string{
		"ip link add xfrm-vpn type xfrm if_id 42",
		"ip -4 addr add 10.99.0.1/32 dev xfrm-vpn",
		"ip link set dev xfrm-vpn mtu 1400 up",
		"ip -4 route replace 10.99.0.0/24 dev xfrm-vpn proto 187",
		"swanctl --load-all --file ",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected command %q in:\n%s", want, joined)
		}
	}

	// Verify Apple .mobileconfig parses as valid XML and carries IKEv2 AEAD params + embedded CA.
	caPEM, err := r.CACertPEM("ikev2.example.com", "ikev2.example.com")
	if err != nil {
		t.Fatalf("CACertPEM: %v", err)
	}
	renderIn := ProfileRenderInput{
		Username:   "alice",
		PublicHost: "ikev2.example.com",
		ServerID:   "ikev2.example.com",
		CACertPEM:  caPEM,
		Routes:     []netip.Prefix{netip.MustParsePrefix("10.20.0.0/24")},
		DNS:        []netip.Addr{netip.MustParseAddr("10.0.0.53")},
		DNSDomains: []string{"corp.internal"},
	}
	mobileCfg := RenderAppleMobileConfig(renderIn)
	var doc any
	if err := xml.Unmarshal([]byte(mobileCfg), &doc); err != nil {
		t.Fatalf("invalid mobileconfig XML: %v\n%s", err, mobileCfg)
	}
	for _, want := range []string{"AES-256-GCM", "SHA2-384", "com.apple.vpn.managed", "com.apple.security.root", "corp.internal"} {
		if !strings.Contains(mobileCfg, want) {
			t.Fatalf("missing %q in mobileconfig", want)
		}
	}

	// Verify Windows PowerShell split-tunnel script.
	ps1 := RenderWindowsPowerShell(renderIn)
	for _, want := range []string{"Add-VpnConnection", "-TunnelType IKEv2", "-SplitTunneling", "GCMAES256", "Add-VpnConnectionRoute -ConnectionName $ConnName -DestinationPrefix '10.20.0.0/24'"} {
		if !strings.Contains(ps1, want) {
			t.Fatalf("missing %q in PowerShell script", want)
		}
	}

	// Verify firewall PolicyBatch renders xfrm-vpn default-deny, cross-interface isolation, and allow rules.
	batch, _, err := firewall.PolicyBatch(firewall.Interfaces{OpenVPN: "tun-vpn", WireGuard: "wg-vpn", IPsec: "xfrm-vpn"}, snap, true)
	if err != nil {
		t.Fatalf("PolicyBatch IPsec: %v", err)
	}
	for _, want := range []string{
		`iifname "xfrm-vpn" drop`,
		`iifname "xfrm-vpn" oifname "tun-vpn" drop`,
		`iifname "xfrm-vpn" ip saddr 10.99.0.2 ip daddr @device_0 accept`,
		`oifname "xfrm-vpn" ct direction reply ct state established ip daddr 10.99.0.2 ip saddr @device_0 accept`,
	} {
		if !strings.Contains(batch, want) {
			t.Fatalf("missing expected IPsec nftables rule %q in:\n%s", want, batch)
		}
	}
}
